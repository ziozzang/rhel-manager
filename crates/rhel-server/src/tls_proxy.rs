//! Optional native HTTPS/TLS 1.2/1.3 listener built on `rustls`.
//! Terminates TLS on the external bind address and proxies cleartext streams to
//! an ephemeral loopback HTTP listener owned by the same `rhel-sec-server` process.

use std::io;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{ServerConfig, ServerConnection, StreamOwned};

pub fn load_tls_server_config(cert_path: &Path, key_path: &Path) -> Result<Arc<ServerConfig>, String> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert_path)
        .map_err(|e| format!("read TLS cert {}: {e}", cert_path.display()))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("parse TLS cert {}: {e}", cert_path.display()))?;
    if certs.is_empty() {
        return Err(format!("no certificates found in {}", cert_path.display()));
    }
    let key = PrivateKeyDer::from_pem_file(key_path)
        .map_err(|e| format!("read TLS private key {}: {e}", key_path.display()))?;

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("configure TLS protocol versions: {e}"))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| format!("configure TLS cert/key pair: {e}"))?;
    Ok(Arc::new(cfg))
}

/// Spawns a background TLS accept loop that accepts HTTPS connections on `public_listener`
/// and bridges each decrypted stream to `backend_addr` (`127.0.0.1:<ephemeral>`).
pub fn spawn_tls_front_proxy(
    public_listener: TcpListener,
    backend_addr: SocketAddr,
    tls_config: Arc<ServerConfig>,
    max_conns: usize,
) {
    static TLS_ACTIVE: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let _ = thread::Builder::new()
        .name("el-tls-accept".into())
        .spawn(move || {
            for incoming in public_listener.incoming().flatten() {
                let Some(slot) = crate::http_limits::Slot::acquire(&TLS_ACTIVE, max_conns) else {
                    continue;
                };
                let cfg = Arc::clone(&tls_config);
                let _ = thread::Builder::new().spawn(move || {
                    let _slot = slot;
                    let _ = handle_tls_tunnel(incoming, backend_addr, cfg);
                });
            }
        });
}

fn handle_tls_tunnel(
    client_tcp: TcpStream,
    backend_addr: SocketAddr,
    tls_config: Arc<ServerConfig>,
) -> io::Result<()> {
    let _ = client_tcp.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = client_tcp.set_write_timeout(Some(Duration::from_secs(60)));
    let _ = client_tcp.set_nodelay(true);

    let mut conn = ServerConnection::new(tls_config)
        .map_err(|e| io::Error::other(format!("rustls ServerConnection: {e}")))?;
    let mut tls_stream = StreamOwned::new(conn, client_tcp);
    // Complete TLS handshake before connecting to the local HTTP worker.
    while tls_stream.conn.is_handshaking() {
        tls_stream.conn.complete_io(&mut tls_stream.sock)?;
    }

    let backend_tcp = TcpStream::connect_timeout(&backend_addr, Duration::from_secs(5))?;
    let _ = backend_tcp.set_read_timeout(Some(Duration::from_secs(120)));
    let _ = backend_tcp.set_write_timeout(Some(Duration::from_secs(120)));
    let _ = backend_tcp.set_nodelay(true);

    // Since `handle_client` uses HTTP/1.1 `Connection: close`, read the single HTTP request
    // from the client (or stream it to backend) and relay the backend response back cleanly.
    // Use non-blocking or split? rustls StreamOwned cannot be split across threads directly,
    // so we multiplex using a brief non-blocking poll loop with zero unsafe code!
    conn = tls_stream.conn;
    let client_sock = tls_stream.sock;
    client_sock.set_nonblocking(true)?;
    backend_tcp.set_nonblocking(true)?;

    let mut tls = StreamOwned::new(conn, client_sock);
    let mut backend = backend_tcp;
    let mut c2b_buf = [0u8; 32 * 1024];
    let mut b2c_buf = [0u8; 32 * 1024];
    let mut client_eof = false;
    let mut backend_eof = false;
    let mut idle_ticks = 0u32;

    use std::io::{Read, Write};
    while !backend_eof {
        let mut progressed = false;

        if !client_eof {
            match tls.read(&mut c2b_buf) {
                Ok(0) => {
                    client_eof = true;
                    let _ = backend.shutdown(std::net::Shutdown::Write);
                }
                Ok(n) => {
                    progressed = true;
                    write_all_nonblocking(&mut backend, &c2b_buf[..n])?;
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(_) => {
                    client_eof = true;
                }
            }
        }

        match backend.read(&mut b2c_buf) {
            Ok(0) => {
                backend_eof = true;
            }
            Ok(n) => {
                progressed = true;
                write_all_nonblocking(&mut tls, &b2c_buf[..n])?;
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            Err(_) => {
                backend_eof = true;
            }
        }

        if progressed {
            idle_ticks = 0;
        } else {
            idle_ticks += 1;
            if idle_ticks > 120_000 {
                break;
            }
            thread::sleep(Duration::from_millis(1));
        }
    }

    let _ = tls.flush();
    Ok(())
}

fn write_all_nonblocking<W: io::Write>(w: &mut W, mut data: &[u8]) -> io::Result<()> {
    let mut retries = 0u32;
    while !data.is_empty() {
        match w.write(data) {
            Ok(0) => return Err(io::Error::new(io::ErrorKind::WriteZero, "write zero")),
            Ok(n) => {
                data = &data[n..];
                retries = 0;
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                retries += 1;
                if retries > 30_000 {
                    return Err(io::Error::new(io::ErrorKind::TimedOut, "tls write timeout"));
                }
                thread::sleep(Duration::from_millis(1));
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

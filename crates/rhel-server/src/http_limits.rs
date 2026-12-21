//! Resource limits for the single-request-per-connection HTTP listener.
use std::env;
use std::io::{self, BufRead, Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

#[derive(Clone)]
pub(super) struct Limits {
    pub body_bytes: usize,
    pub scan_bytes: usize,
    pub secdb_bytes: usize,
    pub header_bytes: usize,
    pub header_count: usize,
    pub connections: usize,
    pub read_time: Duration,
    pub write_time: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            body_bytes: 2 << 20,
            scan_bytes: 32 << 20,
            secdb_bytes: rhel_secdb_core::delivery::MAX_PACKAGE,
            header_bytes: 64 << 10,
            header_count: 64,
            connections: 32,
            read_time: Duration::from_secs(30),
            write_time: Duration::from_secs(30),
        }
    }
}

impl Limits {
    pub fn from_env() -> Result<Self, String> {
        fn setting(name: &str, default: usize) -> Result<usize, String> {
            match env::var(name) {
                Err(env::VarError::NotPresent) => Ok(default),
                Ok(s) => s
                    .parse::<u64>()
                    .ok()
                    .filter(|v| *v > 0)
                    .and_then(|v| usize::try_from(v).ok())
                    .ok_or_else(|| format!("{name} must be a positive integer")),
                Err(_) => Err(format!("invalid {name}")),
            }
        }
        let d = Self::default();
        Ok(Self {
            body_bytes: setting("RHEL_HTTP_BODY_BYTES", d.body_bytes)?,
            scan_bytes: setting("RHEL_HTTP_SCAN_BYTES", d.scan_bytes)?,
            secdb_bytes: setting("RHEL_HTTP_SECDB_BYTES", d.secdb_bytes)?,
            header_bytes: setting("RHEL_HTTP_HEADER_BYTES", d.header_bytes)?,
            header_count: setting("RHEL_HTTP_HEADER_COUNT", d.header_count)?,
            connections: setting("RHEL_HTTP_CONNECTIONS", d.connections)?,
            read_time: Duration::from_secs(setting(
                "RHEL_HTTP_READ_SECS",
                d.read_time.as_secs() as usize,
            )? as u64),
            write_time: Duration::from_secs(setting(
                "RHEL_HTTP_WRITE_SECS",
                d.write_time.as_secs() as usize,
            )? as u64),
        })
    }

    pub fn body_limit(&self, method: &str, path: &str) -> usize {
        match (method, path) {
            ("POST", "/api/v1/scans" | "/api/v1/scans/rpmdb") => self.scan_bytes,
            ("POST", p) if p.starts_with("/api/v1/agents/") && p.ends_with("/snapshot") => {
                self.scan_bytes
            }
            ("POST", p) if p.starts_with("/api/v1/node-ops/agents/") && p.ends_with("/status") => {
                self.scan_bytes
            }
            ("POST", "/api/v1/trust/internal-gpg/sign-rpm") => self.scan_bytes.max(64 << 20),
            ("POST", "/api/v1/mirror-ops/import") => env::var("RHEL_HTTP_PACK_BYTES")
                .ok()
                .and_then(|v| v.parse::<usize>().ok())
                .filter(|v| *v > 0)
                .unwrap_or(512 << 20),
            ("POST", "/api/v1/secdb/upload") => self
                .secdb_bytes
                .min(rhel_secdb_core::delivery::MAX_DATABASE),
            ("POST", "/api/v1/secdb/import") => {
                self.secdb_bytes.min(rhel_secdb_core::delivery::MAX_PACKAGE)
            }
            ("POST", "/api/v1/secdb/reload" | "/api/v1/secdb/refresh" | "/api/v1/secdb/switch") => {
                self.body_bytes.min(16 << 10)
            }
            _ => self.body_bytes,
        }
    }
}

pub(super) struct Slot<'a>(&'a AtomicUsize);

impl<'a> Slot<'a> {
    #[allow(deprecated)] // try_update is newer than the supported Rust 1.89.
    pub fn acquire(active: &'a AtomicUsize, limit: usize) -> Option<Self> {
        active
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                (n < limit).then_some(n + 1)
            })
            .ok()?;
        Some(Self(active))
    }
}

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

fn remaining(deadline: Instant) -> io::Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or(io::ErrorKind::TimedOut.into())
}

pub(super) struct RequestReader(pub TcpStream, pub Instant);

impl RequestReader {
    pub fn extend_deadline(&mut self, min_duration: Duration) {
        let candidate = Instant::now() + min_duration;
        if candidate > self.1 {
            self.1 = candidate;
        }
    }
}

impl Read for RequestReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.set_read_timeout(Some(remaining(self.1)?))?;
        self.0.read(buf)
    }
}

/// The budget includes the request line, delimiters and every header line.
pub(super) fn line(reader: &mut impl BufRead, budget: &mut usize) -> io::Result<String> {
    let mut s = String::new();
    let n = reader.take(*budget as u64).read_line(&mut s)?;
    *budget -= n;
    if !s.ends_with('\n') {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(s)
}

/// Grow the buffer only for bytes that arrived on this connection.
pub(super) fn read_body(reader: &mut impl BufRead, length: usize) -> io::Result<Vec<u8>> {
    let mut body = Vec::new();
    while body.len() < length {
        let available = reader.fill_buf()?;
        let count = available.len().min(length - body.len());
        if count == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        body.try_reserve(count)
            .map_err(|_| io::ErrorKind::OutOfMemory)?;
        body.extend_from_slice(&available[..count]);
        reader.consume(count);
    }
    Ok(body)
}

pub(super) struct ResponseWriter<'a> {
    stream: &'a mut TcpStream,
    deadline: Instant,
}

impl<'a> ResponseWriter<'a> {
    pub fn new(stream: &'a mut TcpStream) -> io::Result<Self> {
        let duration = stream.write_timeout()?.ok_or(io::ErrorKind::InvalidInput)?;
        Ok(Self {
            stream,
            deadline: Instant::now() + duration,
        })
    }
}

impl Write for ResponseWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.stream
            .set_write_timeout(Some(remaining(self.deadline)?))?;
        self.stream.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn connection_slot_is_released_on_drop() {
        let active = AtomicUsize::new(0);
        let slot = Slot::acquire(&active, 1).unwrap();
        assert!(Slot::acquire(&active, 1).is_none());
        drop(slot);
        assert!(Slot::acquire(&active, 1).is_some());
    }

    #[test]
    fn read_and_write_stop_at_their_deadlines() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let _peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let mut stream = listener.accept().unwrap().0;
        let timeout = Duration::from_millis(20);
        let mut reader = RequestReader(stream.try_clone().unwrap(), Instant::now() + timeout);
        assert!(matches!(
            reader.read(&mut [0]).unwrap_err().kind(),
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
        ));
        stream.set_write_timeout(Some(timeout)).unwrap();
        let mut writer = ResponseWriter::new(&mut stream).unwrap();
        std::thread::sleep(timeout + Duration::from_millis(5));
        assert_eq!(
            writer.write(b"x").unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
    }
}

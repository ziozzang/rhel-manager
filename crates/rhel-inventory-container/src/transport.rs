//! HTTP/1 GET over a single local socket, with bounded body, wire size and time.
use crate::{bounded, invalid, json, Result, LIMIT};
use serde_json::Value;
use std::{
    io::{self, Read, Write},
    os::unix::net::UnixStream,
    path::Path,
    time::{Duration, Instant},
};
pub(crate) fn connect(path: &Path) -> Result<UnixStream> {
    use rustix::{
        fs::{fcntl_getfl, fcntl_setfl, OFlags},
        net::{self, AddressFamily, SocketAddrUnix, SocketFlags, SocketType},
    };
    let fd = net::socket_with(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::NONBLOCK | SocketFlags::CLOEXEC,
        None,
    )?;
    net::connect(&fd, &SocketAddrUnix::new(path)?)?;
    fcntl_setfl(&fd, fcntl_getfl(&fd)? - OFlags::NONBLOCK)?;
    Ok(UnixStream::from(fd))
}
pub(crate) fn get(socket: &Path, path: &str, expected_uid: Option<u32>) -> Result<Value> {
    let mut stream = connect(socket)?;
    if let Some(uid) = expected_uid {
        if rustix::net::sockopt::socket_peercred(&stream)?.uid.as_raw() != uid {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Podman socket peer UID mismatch",
            ));
        }
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    stream.set_write_timeout(Some(Duration::from_secs(2)))?;
    write!(stream,"GET {path} HTTP/1.1\r\nHost: localhost\r\nAccept: application/json\r\nConnection: close\r\n\r\n")?;
    let mut wire = Vec::new();
    let mut buf = [0u8; 16384];
    loop {
        let left = deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or(io::ErrorKind::TimedOut)?;
        stream.set_read_timeout(Some(left))?;
        let n = stream.read(&mut buf)?;
        if n == 0 {
            break;
        }
        if wire.len() + n > LIMIT + 65536 {
            return Err(invalid("socket response exceeds limit"));
        }
        wire.extend_from_slice(buf.get(..n).ok_or_else(|| invalid("invalid read size"))?);
    }
    response(&wire)
}
fn response(wire: &[u8]) -> Result<Value> {
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut resp = httparse::Response::new(&mut headers);
    let offset = match resp
        .parse(wire)
        .map_err(|_| invalid("invalid HTTP headers"))?
    {
        httparse::Status::Complete(n) => n,
        _ => return Err(invalid("incomplete HTTP headers")),
    };
    if resp.code != Some(200) {
        return Err(io::Error::other(format!(
            "HTTP {}",
            resp.code.unwrap_or_default()
        )));
    }
    let body = wire
        .get(offset..)
        .ok_or_else(|| invalid("missing HTTP body"))?;
    let header = |k: &str| {
        resp.headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case(k))
            .map(|h| h.value)
    };
    if let Some(enc) = header("transfer-encoding") {
        if !enc.eq_ignore_ascii_case(b"chunked") {
            return Err(invalid("unsupported transfer encoding"));
        }
        return json(&bounded(chunked_transfer::Decoder::new(body), LIMIT)?);
    }
    if let Some(length) = header("content-length") {
        if std::str::from_utf8(length)
            .ok()
            .and_then(|s| s.parse::<usize>().ok())
            != Some(body.len())
        {
            return Err(invalid("invalid content length"));
        }
    }
    if body.len() > LIMIT {
        return Err(invalid("socket response exceeds limit"));
    }
    json(body)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn chunked_truncated_oversize_and_status() {
        assert_eq!(
            response(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n[]\r\n0\r\n\r\n")
                .ok(),
            Some(serde_json::json!([]))
        );
        for b in [
            b"HTTP/1.1 403 Forbidden\r\n\r\nPRIVATE".as_slice(),
            b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\n[]",
            b"\xff",
        ] {
            assert!(response(b).is_err());
        }
    }
}

#[cfg(test)]
mod peer_tests {
    #[test]
    fn rootless_endpoint_requires_socket_peer_to_match_its_user_directory() -> std::io::Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("podman.sock");
        let _listener = std::os::unix::net::UnixListener::bind(&path)?;
        let wrong = rustix::process::geteuid().as_raw() ^ 1;
        let error = super::get(&path, "/version", Some(wrong)).err();
        assert!(error.is_some_and(|e| e.kind() == std::io::ErrorKind::PermissionDenied));
        Ok(())
    }
}

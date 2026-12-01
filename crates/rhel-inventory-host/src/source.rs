use crate::Section;
use rustix::fs::{fcntl_getfl, fcntl_setfl, OFlags};
use std::{
    fs,
    io::{self, Read},
    os::unix::fs::OpenOptionsExt,
    path::Path,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

const LIMIT: usize = 8 * 1024 * 1024;
pub(crate) fn invalid(reason: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason.into())
}
pub(crate) fn text(path: &str) -> io::Result<String> {
    let f = fs::OpenOptions::new()
        .read(true)
        .custom_flags(OFlags::NONBLOCK.bits() as i32)
        .open(path)?;
    if !f.metadata()?.is_file() {
        return Err(invalid("expected a regular file"));
    }
    let mut buf = String::new();
    f.take((LIMIT + 1) as u64).read_to_string(&mut buf)?;
    if buf.len() > LIMIT {
        return Err(invalid("file exceeds 8 MiB limit"));
    }
    Ok(buf)
}
pub(crate) fn names(s: &mut Section, path: &str) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(entries) = s.get(path, fs::read_dir(path)) {
        s.success();
        for (i, e) in entries.enumerate() {
            if i >= 65536 {
                s.gap(path, invalid("directory exceeds entry limit"));
                break;
            }
            if let Some(e) = s.get(path, e) {
                match e.file_name().into_string() {
                    Ok(n) => out.push(n),
                    Err(_) => s.gap(path, invalid("non-UTF-8 filename")),
                }
            }
        }
    }
    out.sort();
    out
}
pub(crate) fn scalar(s: &mut Section, path: &str) -> Option<String> {
    let v = s.get(path, text(path))?;
    if v.trim().is_empty() {
        s.gap(path, invalid("empty attribute"));
        return None;
    }
    Some(v.trim().into())
}
pub(crate) fn rows(
    s: &mut Section,
    path: &str,
    parse: impl Fn(&str) -> io::Result<Option<serde_json::Value>>,
) {
    if let Some(t) = s.get(path, text(path)) {
        s.lines(path, &t, parse);
    }
}
/// Fixed system binary paths, no shell, no inherited credentials or remote bus settings.
/// Drain both pipes without blocking and reap the child on every failure path.
pub(crate) fn command(name: &str, args: &[&str]) -> io::Result<String> {
    let path = ["/usr/sbin", "/usr/bin", "/sbin", "/bin"]
        .iter()
        .map(|p| Path::new(p).join(name))
        .find(|p| p.is_file())
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("{name} not installed")))?;
    let mut child = Command::new(path)
        .args(args)
        .env_clear()
        .env("LC_ALL", "C")
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("SYSTEMD_COLORS", "0")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let result = (|| {
        let mut out = child
            .stdout
            .take()
            .ok_or_else(|| invalid("missing stdout"))?;
        let mut err = child
            .stderr
            .take()
            .ok_or_else(|| invalid("missing stderr"))?;
        fcntl_setfl(&out, fcntl_getfl(&out)? | OFlags::NONBLOCK)?;
        fcntl_setfl(&err, fcntl_getfl(&err)? | OFlags::NONBLOCK)?;
        let start = Instant::now();
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        loop {
            if start.elapsed() > Duration::from_secs(5) {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "query exceeded five seconds",
                ));
            }
            let done = drain(&mut out, &mut stdout)? & drain(&mut err, &mut stderr)?;
            if done {
                if let Some(status) = child.try_wait()? {
                    if !status.success() {
                        let e = String::from_utf8_lossy(&stderr).to_lowercase();
                        return Err(
                            if e.contains("permission denied")
                                || e.contains("operation not permitted")
                                || e.contains("access denied")
                            {
                                io::Error::new(
                                    io::ErrorKind::PermissionDenied,
                                    format!("{name} denied access ({status})"),
                                )
                            } else {
                                io::Error::other(format!("{name} query failed ({status})"))
                            },
                        );
                    }
                    return String::from_utf8(stdout)
                        .map_err(|_| invalid("invalid UTF-8 in tool response"));
                }
            }
            thread::sleep(Duration::from_millis(2));
        }
    })();
    if result.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    result
}
fn drain(r: &mut impl Read, buf: &mut Vec<u8>) -> io::Result<bool> {
    let mut chunk = [0; 8192];
    loop {
        match r.read(&mut chunk) {
            Ok(0) => return Ok(true),
            Ok(n) => {
                if buf.len() + n > LIMIT {
                    return Err(invalid("query exceeds 8 MiB limit"));
                }
                buf.extend_from_slice(chunk.get(..n).ok_or_else(|| invalid("read length"))?);
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(false),
            Err(e) => return Err(e),
        }
    }
}

use rustix::{
    fs::{fcntl_getfl, fcntl_setfl, OFlags},
    process::{kill_process_group, Pid, Signal},
};
use serde::{Deserialize, Serialize};
use std::{
    io::{self, Read},
    os::{fd::AsFd, unix::process::CommandExt},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

const LIMIT: usize = 1024 * 1024;
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CommandResult {
    pub phase: String,
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub stdout: String,
    pub stderr: String,
    pub truncated: bool,
}

impl CommandResult {
    /// All child output combined shares the report's one MiB budget.
    pub(crate) fn record(mut self, log: &mut Vec<Self>) {
        let used: usize = log
            .iter()
            .map(|entry| entry.stdout.len() + entry.stderr.len())
            .sum();
        let mut remaining = LIMIT.saturating_sub(used);
        for stream in [&mut self.stdout, &mut self.stderr] {
            if stream.len() > remaining {
                let mut end = remaining;
                while !stream.is_char_boundary(end) {
                    end -= 1;
                }
                stream.truncate(end);
                self.truncated = true;
            }
            remaining -= stream.len();
        }
        log.push(self);
    }
}

fn nonblocking(fd: impl AsFd) -> io::Result<()> {
    fcntl_setfl(&fd, fcntl_getfl(&fd)? | OFlags::NONBLOCK)?;
    Ok(())
}
fn drain(
    pipe: &mut impl Read,
    bytes: &mut Vec<u8>,
    truncated: &mut bool,
    mut budget: usize,
) -> io::Result<()> {
    let mut buf = [0u8; 8192];
    // Bound each drain pass so a noisy child cannot starve its deadline.
    while budget > 0 {
        let size = budget.min(buf.len());
        match pipe.read(&mut buf[..size]) {
            Ok(0) => break,
            Ok(n) => {
                budget -= n;
                let keep = (LIMIT - bytes.len()).min(n);
                bytes.extend_from_slice(&buf[..keep]);
                *truncated |= keep < n;
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

pub(crate) fn run(cmd: &mut Command, phase: &str, deadline: Instant) -> io::Result<CommandResult> {
    if Instant::now() >= deadline {
        return Err(io::Error::new(io::ErrorKind::TimedOut, "deadline reached"));
    }
    let mut child = cmd
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LC_ALL", "C")
        .env("HOME", "/root")
        .current_dir("/")
        .process_group(0)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let pid =
        Pid::from_raw(child.id() as i32).ok_or_else(|| io::Error::other("invalid child pid"))?;
    let mut timed_out = false;
    let result = (|| {
        let mut out = child
            .stdout
            .take()
            .ok_or_else(|| io::Error::other("missing stdout"))?;
        let mut err = child
            .stderr
            .take()
            .ok_or_else(|| io::Error::other("missing stderr"))?;
        nonblocking(&out)?;
        nonblocking(&err)?;
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut truncated = false;
        loop {
            drain(&mut out, &mut stdout, &mut truncated, 256 * 1024)?;
            drain(&mut err, &mut stderr, &mut truncated, 256 * 1024)?;
            if let Some(status) = child.try_wait()? {
                // A large pipe can still contain a full report when a fast child exits.
                // One extra byte distinguishes a complete report from truncated output.
                drain(&mut out, &mut stdout, &mut truncated, LIMIT + 1)?;
                drain(&mut err, &mut stderr, &mut truncated, LIMIT + 1)?;
                return Ok(CommandResult {
                    phase: phase.into(),
                    exit_code: status.code(),
                    timed_out,
                    stdout: String::from_utf8_lossy(&stdout).into_owned(),
                    stderr: String::from_utf8_lossy(&stderr).into_owned(),
                    truncated,
                });
            }
            if phase != "apply" && Instant::now() >= deadline && !timed_out {
                timed_out = true;
                let _ = kill_process_group(pid, Signal::KILL);
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    })();
    if result.is_err() {
        if phase != "apply" {
            let _ = kill_process_group(pid, Signal::KILL);
        }
        let _ = child.wait();
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn kills_hung_child_at_deadline() {
        let start = Instant::now();
        let result = run(
            Command::new("/usr/bin/sleep").arg("60"),
            "timeout",
            start + Duration::from_millis(200),
        )
        .unwrap();
        assert!(result.timed_out);
        assert!(!matches!(result.exit_code, Some(0)));
        assert!(start.elapsed() < Duration::from_secs(10));
    }
    #[test]
    fn apply_finishes_after_deadline() {
        let r = run(
            Command::new("/usr/bin/sleep").arg("0.3"),
            "apply",
            Instant::now() + Duration::from_millis(100),
        )
        .unwrap();
        assert_eq!(r.exit_code, Some(0));
        assert!(!r.timed_out);
    }
    #[test]
    fn bounds_noisy_children_across_report() {
        let mut log = Vec::new();
        for _ in 0..2 {
            let result = run(
                Command::new("/usr/bin/head").args(["-c", "1200000", "/dev/zero"]),
                "noisy",
                Instant::now() + Duration::from_secs(10),
            )
            .unwrap();
            assert!(result.truncated);
            result.record(&mut log);
        }
        assert_eq!(
            log.iter()
                .map(|c| c.stdout.len() + c.stderr.len())
                .sum::<usize>(),
            LIMIT
        );
        assert_eq!(log[1].exit_code, Some(0));
    }
}

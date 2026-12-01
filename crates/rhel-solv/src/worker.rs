//! libsolv has fatal allocation failures and no interruptible solve API. Run each
//! request in a fresh executable so killing it cannot damage the server's heap.
use super::*;

use std::{
    borrow::Cow,
    io::{Read, Write},
    os::{
        fd::OwnedFd,
        unix::{net::UnixStream, process::CommandExt},
    },
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

const REQUEST_BYTES: u64 = 272 << 20;
const RESPONSE_BYTES: u64 = 16 << 20;
const ITEMS: usize = 100_000;
const WALL_TIME: Duration = Duration::from_secs(15);

// The private worker protocol is bounded before allocation; trailing bytes are invalid.
fn encode(value: &impl Serialize, limit: u64) -> Result<Vec<u8>, postcard::Error> {
    let size = postcard::experimental::serialized_size(value)?;
    if size as u64 > limit {
        return Err(postcard::Error::SerializeBufferFull);
    }
    postcard::to_allocvec(value)
}

fn decode<'a, T: Deserialize<'a>>(bytes: &'a [u8]) -> Result<T, postcard::Error> {
    let (value, trailing) = postcard::take_from_bytes(bytes)?;
    if !trailing.is_empty() {
        return Err(postcard::Error::DeserializeBadEncoding);
    }
    Ok(value)
}

#[derive(Serialize, Deserialize)]
struct Request<'a> {
    host_id: &'a str,
    architecture: &'a str,
    installed: Cow<'a, BTreeSet<Nevra>>,
    #[serde(borrow)]
    installed_md: Option<RpmMd<'a>>,
    active: Cow<'a, BTreeSet<String>>,
    installonly: Cow<'a, BTreeSet<String>>,
    locks: Cow<'a, BTreeMap<String, BTreeSet<Nevra>>>,
    repo_id: &'a str,
    md: RpmMd<'a>,
    fixes: Option<Cow<'a, BTreeSet<Nevra>>>,
    modules: Cow<'a, [ModuleContext]>,
    target: Target<'a>,
    erase: bool,
}

#[derive(Serialize, Deserialize)]
enum Target<'a> {
    Security,
    Package(&'a str),
    Exact(Cow<'a, Nevra>),
}

impl Request<'_> {
    fn solve(self) -> Result<Preview, Error> {
        let host = HostSnapshot {
            id: self.host_id,
            architecture: self.architecture,
            installed: &self.installed,
            installed_metadata: self.installed_md,
            active_modules: &self.active,
            installonly_names: &self.installonly,
            versionlocks: &self.locks,
        };
        let repo = RepositorySnapshot {
            id: self.repo_id,
            metadata: self.md,
            security_fixes: self.fixes.as_deref(),
            modules: &self.modules,
        };
        let upgrade = match &self.target {
            Target::Security => Upgrade::Security,
            Target::Package(n) => Upgrade::Package(n),
            Target::Exact(p) => Upgrade::Exact(p),
        };
        calculate(&host, &repo, upgrade, self.erase)
    }
}

pub fn worker_main() -> Result<(), Box<dyn std::error::Error>> {
    let mut input = Vec::new();
    std::io::stdin()
        .take(REQUEST_BYTES + 1)
        .read_to_end(&mut input)?;
    if input.len() as u64 > REQUEST_BYTES {
        return Err(Error::Limit.into());
    }
    let request: Request<'_> = decode(&input)?;
    let result = request.solve();
    let output = encode(&result, RESPONSE_BYTES)
        .or_else(|_| encode(&Result::<Preview, _>::Err(Error::Limit), RESPONSE_BYTES))?;
    std::io::stdout().write_all(&output)?;
    Ok(())
}

fn wait(child: &mut Child, deadline: Instant) -> Result<(), Error> {
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                return if status.success() {
                    Ok(())
                } else {
                    Err(Error::Worker)
                }
            }
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(5)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(Error::Limit);
            }
        }
    }
}

pub(super) fn run(
    path: &std::path::Path,
    host: &HostSnapshot<'_>,
    repo: &RepositorySnapshot<'_>,
    upgrade: Upgrade<'_>,
    erase: bool,
) -> Result<Preview, Error> {
    let deadline = Instant::now() + WALL_TIME;
    let mut budget = ITEMS;
    let mut charge = |n| {
        budget = budget.checked_sub(n).ok_or(Error::Limit)?;
        Ok::<(), Error>(())
    };
    for n in [
        host.installed.len(),
        host.active_modules.len(),
        host.installonly_names.len(),
        host.versionlocks.len(),
        repo.modules.len(),
        repo.security_fixes.map_or(0, BTreeSet::len),
    ] {
        charge(n)?;
    }
    for m in repo.modules {
        charge(m.artifacts.len())?;
        charge(m.demodularized.len())?;
    }
    for allowed in host.versionlocks.values() {
        charge(allowed.len())?;
    }
    for md in [Some(repo.metadata), host.installed_metadata]
        .into_iter()
        .flatten()
    {
        for bytes in [Some(md.primary), md.filelists].into_iter().flatten() {
            if bytes.len() > metadata::XML_BYTES {
                return Err(Error::Limit);
            }
        }
    }
    let target = match upgrade {
        Upgrade::Security => Target::Security,
        Upgrade::Package(name) => Target::Package(name),
        Upgrade::Exact(p) => Target::Exact(Cow::Borrowed(p)),
    };
    let request = Request {
        host_id: host.id,
        architecture: host.architecture,
        installed: Cow::Borrowed(host.installed),
        installed_md: host.installed_metadata,
        active: Cow::Borrowed(host.active_modules),
        installonly: Cow::Borrowed(host.installonly_names),
        locks: Cow::Borrowed(host.versionlocks),
        repo_id: repo.id,
        md: repo.metadata,
        fixes: repo.security_fixes.map(Cow::Borrowed),
        modules: Cow::Borrowed(repo.modules),
        target,
        erase,
    };
    let input = encode(&request, REQUEST_BYTES).map_err(|_| Error::Limit)?;
    if !path.is_absolute() {
        return Err(Error::Worker);
    }
    let mut cmd = Command::new(path);
    cmd.env_clear();
    let (mut channel, peer) = UnixStream::pair().map_err(|_| Error::Worker)?;
    let input_fd = OwnedFd::from(peer.try_clone().map_err(|_| Error::Worker)?);
    cmd.stdin(input_fd)
        .stdout(OwnedFd::from(peer))
        .stderr(Stdio::null());
    // SAFETY: only async-signal-safe system calls run between fork and exec.
    unsafe {
        cmd.pre_exec(|| {
            for (kind, cap) in [
                (libc::RLIMIT_AS, 768 << 20),
                (libc::RLIMIT_CPU, 12),
                (libc::RLIMIT_STACK, 16 << 20),
                (libc::RLIMIT_CORE, 0),
            ] {
                let mut inherited = libc::rlimit {
                    rlim_cur: 0,
                    rlim_max: 0,
                };
                if libc::getrlimit(kind, &mut inherited) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                let cap = inherited.rlim_cur.min(cap);
                let limit = libc::rlimit {
                    rlim_cur: cap,
                    rlim_max: cap,
                };
                if libc::setrlimit(kind, &limit) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| Error::WorkerStart(e.raw_os_error().unwrap_or(0)))?;
    drop(cmd); // Close the parent's copies of the worker socket.
    let result = exchange(&mut channel, &input, deadline);
    if result.is_err() {
        let _ = child.kill();
    }
    let status = wait(&mut child, deadline);
    let bytes = result?;
    status?;
    decode(&bytes).map_err(|_| Error::NativeResult)?
}

fn remaining(deadline: Instant) -> Result<Duration, Error> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or(Error::Limit)
}

fn io_error(err: std::io::Error) -> Error {
    match err.kind() {
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut => Error::Limit,
        _ => Error::Worker,
    }
}

fn exchange(
    socket: &mut UnixStream,
    mut request: &[u8],
    deadline: Instant,
) -> Result<Vec<u8>, Error> {
    while !request.is_empty() {
        socket
            .set_write_timeout(Some(remaining(deadline)?))
            .map_err(io_error)?;
        let sent = socket.write(request).map_err(io_error)?;
        if sent == 0 {
            return Err(Error::Worker);
        }
        request = request.get(sent..).ok_or(Error::NativeResult)?;
    }
    socket
        .shutdown(std::net::Shutdown::Write)
        .map_err(io_error)?;
    let mut response = Vec::new();
    let mut buffer = [0; 16384];
    loop {
        socket
            .set_read_timeout(Some(remaining(deadline)?))
            .map_err(io_error)?;
        let count = socket.read(&mut buffer).map_err(io_error)?;
        if count == 0 {
            return Ok(response);
        }
        if response.len() + count > RESPONSE_BYTES as usize {
            return Err(Error::Limit);
        }
        response.extend_from_slice(buffer.get(..count).ok_or(Error::NativeResult)?);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn expired_worker_is_killed_and_reaped() -> Result<(), Box<dyn std::error::Error>> {
        let mut child = Command::new("sleep").arg("60").spawn()?;
        assert!(matches!(
            wait(&mut child, Instant::now()),
            Err(Error::Limit)
        ));
        assert!(child.try_wait()?.is_some());
        Ok(())
    }

    #[test]
    fn silent_worker_cannot_block_the_response() -> Result<(), Box<dyn std::error::Error>> {
        let (mut parent, _peer) = UnixStream::pair()?;
        assert!(matches!(
            exchange(
                &mut parent,
                b"test",
                Instant::now() + Duration::from_millis(20)
            ),
            Err(Error::Limit)
        ));
        Ok(())
    }
}

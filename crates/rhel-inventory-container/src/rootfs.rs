//! A proc path is evidence, never an instruction to join a string to that path.
//! Capture the root while the process directory is pinned and hand off that fd.
use crate::{bounded, invalid, valid_id, Result};
use pathrs::{flags::OpenFlags, Root};
use rustix::fs::{openat, openat2, Mode, OFlags, ResolveFlags};
use serde::Serialize;
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::{fs::File, io, os::unix::fs::MetadataExt, path::Path};

#[derive(Debug, Serialize)]
pub struct RootLocator {
    pub path: String,
    #[serde(skip)]
    root: Rootfs,
}

#[derive(Debug)]
pub struct Rootfs(Root);

impl RootLocator {
    pub(crate) fn capture(pid: u32, id: &str) -> Result<Self> {
        if !valid_id(id) || pid == 0 {
            return Err(invalid("invalid runtime identity"));
        }
        if Path::new("/.dockerenv").exists() || Path::new("/run/.containerenv").exists() {
            return Err(io::Error::other("collector is inside a container"));
        }
        let proc = File::open(format!("/proc/{pid}"))?;
        let cgroup = File::from(openat(
            &proc,
            "cgroup",
            OFlags::RDONLY | OFlags::CLOEXEC,
            Mode::empty(),
        )?);
        let bytes = bounded(cgroup, 128 * 1024)?;
        let groups = std::str::from_utf8(&bytes).map_err(|_| invalid("invalid cgroup"))?;
        if !groups
            .lines()
            .filter_map(|l| l.splitn(3, ':').nth(2))
            .flat_map(|p| p.split('/'))
            .any(|part| {
                part == id
                    || ["docker-", "libpod-", "cri-containerd-", "crio-"]
                        .iter()
                        .any(|p| {
                            part.strip_prefix(p).and_then(|s| s.strip_suffix(".scope")) == Some(id)
                        })
            })
        {
            return Err(invalid("init PID cgroup does not identify this container"));
        }
        let root = File::from(openat(
            &proc,
            "root",
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )?);
        let actual = root.metadata()?;
        let host = std::fs::metadata("/")?;
        if (actual.dev(), actual.ino()) == (host.dev(), host.ino()) {
            return Err(invalid("container root equals collector root"));
        }
        Ok(Self {
            path: format!("/proc/{pid}/root"),
            root: Rootfs(Root::from_fd(root)),
        })
    }

    pub fn root(&self) -> &Rootfs {
        &self.root
    }
}

impl Rootfs {
    /// Resolve inside the held root (including absolute symlinks). pathrs uses
    /// openat2 when available and an in-root component resolver on old kernels.
    /// Verify inode type before reopening so device and FIFO opens have no effects.
    pub fn open_regular(&self, path: &Path, max_bytes: u64) -> Result<File> {
        let fd = match openat2(
            &self.0,
            path,
            OFlags::PATH | OFlags::CLOEXEC,
            Mode::empty(),
            ResolveFlags::IN_ROOT | ResolveFlags::NO_MAGICLINKS | ResolveFlags::NO_XDEV,
        ) {
            Ok(fd) => fd,
            Err(rustix::io::Errno::NOSYS) => {
                let fd = OwnedFd::from(self.0.resolve(path).map_err(path_error)?);
                // A bind mount can have the same st_dev as the root. Compare
                // mount IDs while both handles are pinned, before opening data.
                if mount_id(&self.0)? != mount_id(&fd)? {
                    return Err(io::Error::from(rustix::io::Errno::XDEV));
                }
                fd
            }
            Err(e) => return Err(e.into()),
        };
        let pinned = File::from(fd);
        let meta = pinned.metadata()?;
        if !meta.is_file() || meta.len() > max_bytes {
            return Err(invalid("unexpected file type or size"));
        }
        pathrs::Handle::from_fd(pinned)
            .reopen(OpenFlags::O_RDONLY | OpenFlags::O_NONBLOCK)
            .map_err(path_error)
    }
}
fn mount_id(fd: impl AsFd) -> Result<u64> {
    let path = format!("/proc/self/fdinfo/{}", fd.as_fd().as_raw_fd());
    let data = bounded(File::open(path)?, 4096)?;
    std::str::from_utf8(&data)
        .ok()
        .and_then(|s| s.lines().find_map(|l| l.strip_prefix("mnt_id:")))
        .and_then(|s| s.trim().parse().ok())
        .ok_or_else(|| invalid("mount identity unavailable"))
}
fn path_error(e: pathrs::error::Error) -> io::Error {
    if let pathrs::error::ErrorKind::OsError(Some(n)) = e.kind() {
        io::Error::from_raw_os_error(n)
    } else {
        invalid("in-root resolution failed")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, io::Read, os::unix::fs::symlink};
    #[test]
    fn refuses_other_mount_before_reading() -> Result<()> {
        let root = Rootfs(Root::from_fd(File::open("/")?));
        let err = root
            .open_regular(Path::new("proc/version"), 4096)
            .err()
            .ok_or_else(|| invalid("unexpected cross-mount read"))?;
        assert_eq!(
            err.raw_os_error(),
            Some(rustix::io::Errno::XDEV.raw_os_error())
        );
        Ok(())
    }
    #[test]
    fn confines_absolute_and_relative_symlinks_and_rejects_special_files() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path();
        fs::create_dir(path.join("db"))?;
        fs::write(path.join("db/Packages"), b"fixture")?;
        symlink("/db", path.join("rpm"))?;
        symlink("../../../../db", path.join("relative"))?;
        symlink("/etc/passwd", path.join("outside"))?;
        rustix::fs::mknodat(
            rustix::fs::CWD,
            path.join("fifo"),
            rustix::fs::FileType::Fifo,
            Mode::from_raw_mode(0o600),
            0,
        )?;
        let root = Rootfs(Root::from_fd(File::open(path)?));
        for p in ["rpm/Packages", "relative/Packages"] {
            let mut s = String::new();
            root.open_regular(Path::new(p), 7)?.read_to_string(&mut s)?;
            assert_eq!(s, "fixture");
        }
        for p in ["outside", "fifo", "db", "rpm/Packages"] {
            assert!(root.open_regular(Path::new(p), 1).is_err());
        }
        Ok(())
    }
}

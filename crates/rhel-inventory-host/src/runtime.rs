use crate::{source::invalid, Inventory, Section};
use rustix::{
    fd::OwnedFd,
    fs::{self, AtFlags, Dir, FileType, Mode, OFlags, ResolveFlags},
    io::Errno,
};
use serde::Serialize;
use serde_json::json;
use std::{
    ffi::{CStr, OsStr},
    io,
    os::unix::ffi::OsStrExt,
    path::Path,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum Ownership {
    Rpm,
    NonRpm,
    Unknown,
}

const DIR_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);
const MAX_ENTRIES: usize = 120_000;
pub(crate) fn collect(r: &mut Inventory, owner: &impl Fn(&Path) -> Ownership) {
    let s = r.section("runtime_paths");
    for root in ["/usr/bin", "/usr/local", "/opt", "/app", "/srv"] {
        let Some(fd) = s.get(
            root,
            fs::open(root, DIR_FLAGS, Mode::empty()).map_err(Into::into),
        ) else {
            continue;
        };
        let Some(st) = s.get(root, fs::fstat(&fd).map_err(Into::into)) else {
            continue;
        };
        let mut walker = Walker {
            s,
            owner,
            dev: st.st_dev,
            remaining: MAX_ENTRIES,
            legacy: false,
        };
        walker.walk(&fd, Path::new(root), 0, root != "/usr/bin");
        if walker.remaining == 0 {
            walker
                .s
                .gap(root, invalid("runtime scan entry limit reached"));
        }
    }
    let unknown = s
        .records
        .iter()
        .filter(|r| {
            r.value
                .get("rpm_ownership")
                .and_then(serde_json::Value::as_str)
                == Some("Unknown")
        })
        .count();
    if unknown > 0 {
        s.gap(
            "RPM file ownership index",
            io::Error::other(format!(
                "RPM ownership unknown for {unknown} observed paths"
            )),
        );
    }
}
struct Walker<'a, F> {
    s: &'a mut Section,
    owner: &'a F,
    dev: rustix::fs::Dev,
    remaining: usize,
    legacy: bool,
}
impl<F: Fn(&Path) -> Ownership> Walker<'_, F> {
    fn child(&mut self, fd: &OwnedFd, name: &CStr) -> io::Result<OwnedFd> {
        if !self.legacy {
            match fs::openat2(
                fd,
                name,
                DIR_FLAGS,
                Mode::empty(),
                ResolveFlags::NO_XDEV | ResolveFlags::NO_SYMLINKS,
            ) {
                Err(Errno::NOSYS) => self.legacy = true,
                r => return r.map_err(Into::into),
            }
        }
        let child = fs::openat(fd, name, DIR_FLAGS, Mode::empty())?;
        if fs::fstat(&child)?.st_dev != self.dev {
            return Err(Errno::XDEV.into());
        }
        Ok(child)
    }
    fn walk(&mut self, fd: &OwnedFd, path: &Path, depth: usize, recurse: bool) {
        let src = path.to_string_lossy();
        let Some(dir) = self.s.get(&src, Dir::read_from(fd).map_err(Into::into)) else {
            return;
        };
        self.s.success();
        for entry in dir {
            if self.remaining == 0 {
                return;
            }
            let Some(entry) = self.s.get(&src, entry.map_err(Into::into)) else {
                continue;
            };
            let name = entry.file_name();
            if matches!(name.to_bytes(), b"." | b"..") {
                continue;
            }
            self.remaining -= 1;
            let path = path.join(OsStr::from_bytes(name.to_bytes()));
            let Some(p) = path.to_str() else {
                self.s.gap(&src, invalid("non-UTF-8 runtime path skipped"));
                continue;
            };
            let mut ft = entry.file_type();
            if ft == FileType::Unknown {
                let Some(st) = self.s.get(
                    p,
                    fs::statat(fd, name, AtFlags::SYMLINK_NOFOLLOW).map_err(Into::into),
                ) else {
                    continue;
                };
                ft = FileType::from_raw_mode(st.st_mode);
            }
            if ft == FileType::Directory && recurse {
                if depth >= 48 {
                    self.s.gap(p, invalid("runtime scan depth limit reached"));
                    continue;
                }
                match self.child(fd, name) {
                    Ok(child) => self.walk(&child, &path, depth + 1, true),
                    Err(e) => self.s.gap(p, e),
                }
            } else if matches!(ft, FileType::RegularFile | FileType::Symlink) {
                let Some(kind) = name.to_str().ok().and_then(runtime_kind) else {
                    continue;
                };
                // Metadata only. Follow executable aliases for validity, never for traversal.
                let Some(st) = self.s.get(
                    p,
                    fs::statat(fd, name, AtFlags::empty()).map_err(Into::into),
                ) else {
                    continue;
                };
                if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile
                    || (kind != "jar" && st.st_mode & 0o111 == 0)
                {
                    continue;
                }
                let ownership = (self.owner)(&path);
                self.s.record(p,json!({"kind":kind,"path":p,"symlink":ft==FileType::Symlink,"rpm_ownership":ownership}));
            }
        }
    }
}
pub(crate) fn runtime_kind(name: &str) -> Option<&'static str> {
    if name.ends_with(".jar") {
        return Some("jar");
    }
    if matches!(name, "node" | "nodejs") {
        return Some("node");
    }
    for kind in ["python", "pip"] {
        if let Some(v) = name.strip_prefix(kind) {
            if v.is_empty()
                || v.split('.')
                    .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
            {
                return Some(kind);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn native_and_legacy_walkers_stop_at_mounts_and_directory_symlinks(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let root = fs::open("/", DIR_FLAGS, Mode::empty())?;
        let temp = tempfile::tempdir()?;
        std::fs::write(temp.path().join("app.jar"), "fixture")?;
        std::os::unix::fs::symlink("/", temp.path().join("escape"))?;
        let fd = fs::open(temp.path(), DIR_FLAGS, Mode::empty())?;
        for legacy in [false, true] {
            let mut s = Section::default();
            let mut walker = Walker {
                s: &mut s,
                owner: &|_: &Path| Ownership::NonRpm,
                dev: fs::fstat(&root)?.st_dev,
                remaining: 50,
                legacy,
            };
            assert_eq!(
                walker
                    .child(&root, c"proc")
                    .err()
                    .and_then(|e| e.raw_os_error()),
                Some(Errno::XDEV.raw_os_error())
            );
            walker.dev = fs::fstat(&fd)?.st_dev;
            walker.walk(&fd, temp.path(), 0, true);
            assert_eq!(s.records.len(), 1);
            assert_eq!(
                s.records.first().and_then(|r| r.value.get("rpm_ownership")),
                Some(&json!("NonRpm"))
            );
        }
        Ok(())
    }
}

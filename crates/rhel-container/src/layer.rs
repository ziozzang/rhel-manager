use super::*;
use std::{
    collections::BTreeSet,
    io::{Read, Seek},
    path::{Component, Path},
};

pub(crate) const DIRS: [&str; 3] = ["var/lib/rpm", "usr/lib/sysimage/rpm", "usr/share/rpm"];
const FILES: [&str; 4] = [
    "Packages",
    "Packages.db",
    "rpmdb.sqlite",
    "rpmdb.sqlite-wal",
];
pub(crate) fn candidates() -> impl Iterator<Item = PathBuf> {
    DIRS.into_iter()
        .flat_map(|dir| FILES.map(|f| Path::new(dir).join(f)))
}
pub(crate) fn relevant(path: &Path) -> bool {
    DIRS.iter().any(|d| Path::new(d).starts_with(path)) || database(path)
}
pub(crate) fn database(path: &Path) -> bool {
    DIRS.iter().any(|d| path.parent() == Some(Path::new(d)))
        && path
            .file_name()
            .is_some_and(|name| FILES.iter().any(|f| name == *f))
}
// Only recognized RPM-directory aliases may shadow a lower directory. No link
// is ever followed on the host. The target directory is scanned independently.
pub(crate) fn check_alias(path: &Path, link: &Path) -> Result<()> {
    let mut target = path.parent().unwrap_or(Path::new("")).to_owned();
    for c in link.components() {
        match c {
            Component::RootDir => target.clear(),
            Component::Normal(n) => target.push(n),
            Component::CurDir => (),
            Component::ParentDir if target.pop() => (),
            _ => return Err(Error::Invalid("link escapes image")),
        }
    }
    if DIRS.contains(&path.to_str().unwrap_or(""))
        && DIRS.contains(&target.to_str().unwrap_or(""))
        && path != target
    {
        Ok(())
    } else {
        Err(Error::Unsupported("link on an RPM lookup path"))
    }
}
#[derive(Default)]
pub(crate) struct Layer {
    pub files: Databases,
    /// Whiteouts, opaque directories and non-directories hide the lower tree.
    pub hides: BTreeSet<PathBuf>,
    // Reject an incoherent layer instead of exposing a child of a symlink.
    pub nondirs: BTreeSet<PathBuf>,
    pub dirs: BTreeSet<PathBuf>,
}
impl Layer {
    pub fn capture(
        &mut self,
        path: &Path,
        input: &mut impl Read,
        size: u64,
        limits: &Limits,
    ) -> Result<()> {
        if size > limits.database_bytes {
            return Err(Error::Limit("database file"));
        }
        let mut f = match limits.temporary_directory {
            Some(dir) => tempfile::tempfile_in(dir)?,
            None => tempfile::tempfile()?,
        };
        if io::copy(&mut input.take(size), &mut f)? != size {
            return Err(Error::Invalid("truncated database"));
        }
        f.rewind()?;
        if self.files.insert(path.into(), f).is_some() {
            return Err(Error::Invalid("duplicate database"));
        }
        Ok(())
    }
}
#[derive(Default)]
pub(crate) struct View {
    files: Databases,
    hidden: BTreeSet<PathBuf>,
}
impl View {
    pub fn hides(&self, path: &Path) -> bool {
        path.ancestors().any(|a| self.hidden.contains(a))
    }
    pub fn apply(&mut self, layer: Layer) -> Result<()> {
        for non in &layer.nondirs {
            if layer
                .files
                .keys()
                .chain(&layer.dirs)
                .any(|p| p.starts_with(non) && p != non)
                || layer.dirs.contains(non)
            {
                return Err(Error::Invalid("non-directory has descendants"));
            }
        }
        for (path, file) in layer.files {
            if !self.hides(&path) {
                self.files.entry(path).or_insert(file);
            }
        }
        self.hidden.extend(layer.hides);
        self.hidden.extend(layer.nondirs);
        Ok(())
    }
    pub fn finish(self) -> Databases {
        self.files
    }
}

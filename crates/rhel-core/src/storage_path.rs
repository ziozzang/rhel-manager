//! Names used by repository and scan storage. Storage roots are service-owned.
use std::fs;
use std::io::{self, ErrorKind};
use std::path::{Component, Path, PathBuf};

/// A validated identifier exposes only storage-root-relative resolution.
/// ```compile_fail
/// use rhel_core::storage_path::StorageName;
/// let id = StorageName::new("baseos").unwrap();
/// let _ = std::path::Path::new("raw").join(id);
/// ```
#[derive(Clone, Copy)]
pub struct StorageName<'a>(&'a str);

impl<'a> StorageName<'a> {
    pub fn new(name: &'a str) -> io::Result<Self> {
        if name.is_empty()
            || name.len() > 240
            || name.starts_with('.')
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "invalid storage name",
            ));
        }
        Ok(Self(name))
    }

    pub fn under(self, root: &Path, children: &[&str]) -> io::Result<PathBuf> {
        safe_join(
            root,
            std::iter::once(self.0).chain(children.iter().copied()),
        )
    }
}

/// Resolve each existing component against the trusted directory. Reject even
/// dangling links and check the complete destination before creation or removal.
/// File components can include package-version characters beyond the API ID alphabet.
pub fn safe_join(
    root: &Path,
    components: impl IntoIterator<Item = impl AsRef<str>>,
) -> io::Result<PathBuf> {
    if fs::symlink_metadata(root)?.file_type().is_symlink() {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "linked storage root",
        ));
    }
    let root = root.canonicalize()?;
    let mut destination = root.clone();
    for component in components {
        let part = component.as_ref();
        if part.contains(['/', '\\'])
            || !matches!(
                Path::new(part).components().next(),
                Some(Component::Normal(_))
            )
        {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "invalid storage component",
            ));
        }
        destination.push(part);
        match fs::symlink_metadata(&destination) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(io::Error::new(
                    ErrorKind::InvalidInput,
                    "linked storage path",
                ))
            }
            Ok(_) => destination = destination.canonicalize()?,
            Err(e) if e.kind() == ErrorKind::NotFound => (),
            Err(e) => return Err(e),
        }
    }
    if destination == root || !destination.starts_with(&root) {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "destination outside storage directory",
        ));
    }
    Ok(destination)
}

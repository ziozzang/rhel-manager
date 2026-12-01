//! Runtime metadata identifies immutable layer directories. Image-controlled
//! entries are inspected through pinned descriptors, one component at a time.
use super::{
    archive::Config,
    layer::{self, Layer, View},
    *,
};
use rustix::{
    fs::{self as sys, Mode, OFlags, ResolveFlags},
    io::Errno,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    ffi::OsStr,
    io::Read,
    os::{
        fd::AsRawFd,
        unix::{
            ffi::OsStrExt,
            fs::{FileTypeExt, MetadataExt},
        },
    },
    path::Path,
};

/// Select the namespace configured by the trusted overlay mount options.
#[derive(Debug, Clone, Copy)]
pub enum OverlayNamespace {
    Trusted,
    User,
}
impl OverlayNamespace {
    fn check(self) -> Result<()> {
        if matches!(self, Self::Trusted)
            && !rustix::thread::capabilities(None)?
                .effective
                .contains(rustix::thread::CapabilitySet::SYS_ADMIN)
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "trusted overlay attributes require CAP_SYS_ADMIN",
            )
            .into());
        }
        Ok(())
    }
    fn attr(self, file: &File, suffix: &str) -> Result<Option<Vec<u8>>> {
        let ns = match self {
            Self::Trusted => "trusted",
            Self::User => "user",
        };
        let mut buf = [0; 256];
        match sys::fgetxattr(file, format!("{ns}.overlay.{suffix}"), &mut buf[..]) {
            Ok(n) => Ok(Some(
                buf.get(..n)
                    .ok_or(Error::Invalid("attribute size"))?
                    .to_vec(),
            )),
            Err(Errno::NODATA | Errno::NOTSUP) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }
}
// st_dev alone cannot distinguish a bind mount on the same filesystem.
fn mount_id(f: &File) -> Result<u64> {
    let info = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", f.as_raw_fd()))?;
    info.lines()
        .find_map(|l| l.strip_prefix("mnt_id:"))
        .and_then(|id| id.trim().parse().ok())
        .ok_or(Error::Invalid("missing mount ID"))
}
fn child(dir: &File, name: &OsStr) -> Result<Option<File>> {
    if Path::new(name).file_name() != Some(name) {
        return Err(Error::Invalid("invalid path component"));
    }
    let flags = OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let resolved = sys::openat2(
        dir,
        name,
        flags,
        Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_MAGICLINKS | ResolveFlags::NO_XDEV,
    );
    let legacy = matches!(resolved, Err(Errno::NOSYS));
    let pin = if legacy {
        sys::openat(dir, name, flags, Mode::empty())
    } else {
        resolved
    };
    let f = match pin {
        Ok(fd) => File::from(fd),
        Err(Errno::NOENT) => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    if legacy && (f.metadata()?.dev() != dir.metadata()?.dev() || mount_id(&f)? != mount_id(dir)?) {
        return Err(Error::Invalid("mount boundary"));
    }
    Ok(Some(f))
}
// O_PATH pins even special files without triggering their open methods.
fn readable(pin: &File) -> Result<File> {
    let m = pin.metadata()?;
    if !m.is_dir() && !m.is_file() {
        return Err(Error::Invalid("expected directory or regular file"));
    }
    use std::os::unix::fs::OpenOptionsExt;
    Ok(File::options()
        .read(true)
        .custom_flags(OFlags::NONBLOCK.bits() as i32)
        .open(format!("/proc/self/fd/{}", pin.as_raw_fd()))?)
}
fn at(root: &File, path: &str) -> Result<File> {
    let mut d = root.try_clone()?;
    for name in path.split('/') {
        d = child(&d, OsStr::new(name))?
            .ok_or(Error::Invalid("missing storage metadata or layer"))?;
    }
    readable(&d)
}
fn bytes(root: &File, path: &str, limit: u64) -> Result<Vec<u8>> {
    let f = at(root, path)?;
    if !f.metadata()?.is_file() || f.metadata()?.len() > limit {
        return Err(Error::Invalid("storage metadata size or type"));
    }
    let mut buf = vec![];
    f.take(limit + 1).read_to_end(&mut buf)?;
    if buf.len() as u64 > limit {
        return Err(Error::Limit("storage metadata"));
    }
    Ok(buf)
}
fn marker(dir: &File, name: &OsStr) -> Result<bool> {
    let Some(f) = child(dir, name)? else {
        return Ok(false);
    };
    let m = f.metadata()?;
    if !m.is_file() || m.len() != 0 {
        return Err(Error::Invalid("invalid whiteout marker"));
    }
    Ok(true)
}
fn inspect_dir(
    dir: &File,
    path: &Path,
    view: &View,
    layer: &mut Layer,
    limits: &Limits,
    ns: OverlayNamespace,
    remaining: &mut u64,
) -> Result<()> {
    let read = readable(dir)?;
    if ns.attr(&read, "redirect")?.is_some() || ns.attr(&read, "metacopy")?.is_some() {
        return Err(Error::Unsupported("overlay redirect or metacopy"));
    }
    match ns.attr(&read, "opaque")?.as_deref() {
        Some(b"y") => {
            layer.hides.insert(path.to_owned());
        }
        Some(b"x") | None => (),
        _ => return Err(Error::Invalid("opaque attribute")),
    }
    if marker(dir, OsStr::new(".wh..wh..opq"))? {
        layer.hides.insert(path.to_owned());
    }
    let mut names = BTreeSet::new();
    for p in layer::candidates() {
        if let Some(n) = p.strip_prefix(path).ok().and_then(|p| p.iter().next()) {
            names.insert(n.to_owned());
        }
    }
    for name in names {
        let next = path.join(&name);
        if view.hides(&next) {
            continue;
        }
        let mut whiteout = std::ffi::OsString::from(".wh.");
        whiteout.push(&name);
        if marker(dir, &whiteout)? {
            layer.hides.insert(next.clone());
        }
        let Some(f) = child(dir, &name)? else {
            continue;
        };
        let m = f.metadata()?;
        if m.file_type().is_char_device() && m.rdev() == 0 {
            layer.hides.insert(next);
            continue;
        }
        if m.is_dir() {
            if layer::database(&next) {
                return Err(Error::Invalid("directory at database path"));
            }
            layer.dirs.insert(next.clone());
            inspect_dir(&f, &next, view, layer, limits, ns, remaining)?;
        } else {
            layer.nondirs.insert(next.clone());
            if m.file_type().is_symlink() {
                let target = sys::readlinkat(&f, "", Vec::new())?;
                layer::check_alias(&next, Path::new(OsStr::from_bytes(target.to_bytes())))?;
            } else if m.is_file() {
                let mut read = readable(&f)?;
                if ns.attr(&read, "whiteout")?.is_some() {
                    if m.len() != 0 {
                        return Err(Error::Invalid("nonempty native whiteout"));
                    }
                    continue;
                }
                if ns.attr(&read, "metacopy")?.is_some() {
                    return Err(Error::Unsupported("metacopy file"));
                }
                if layer::database(&next) {
                    *remaining = remaining
                        .checked_sub(m.len())
                        .ok_or(Error::Limit("native database bytes"))?;
                    layer.capture(&next, &mut read, m.len(), limits)?;
                }
            } else {
                return Err(Error::Invalid("special file on RPM lookup path"));
            }
        }
    }
    Ok(())
}
/// Scan a caller-pinned, topmost-first sequence of diff directories.
pub fn scan_diff_dirs(
    top_first: &[File],
    ns: OverlayNamespace,
    limits: Limits,
) -> Result<Databases> {
    ns.check()?;
    if top_first.len() > limits.layers {
        return Err(Error::Limit("layer count"));
    }
    let mut remaining = limits.decoded_bytes.min(limits.database_total_bytes);
    let mut view = View::default();
    for dir in top_first {
        let mut layer = Layer::default();
        inspect_dir(
            dir,
            Path::new(""),
            &view,
            &mut layer,
            &limits,
            ns,
            &mut remaining,
        )?;
        view.apply(layer)?;
    }
    Ok(view.finish())
}
#[derive(Deserialize)]
struct Image {
    id: String,
    layer: String,
}
#[derive(Deserialize)]
struct Record {
    id: String,
    #[serde(default)]
    parent: String,
    #[serde(default)]
    flags: serde_json::Value,
}
/// Scan overlay containers/storage by full image ID under its graphroot.
pub fn scan_containers_storage(
    root: &File,
    image_id: &str,
    ns: OverlayNamespace,
    limits: Limits,
) -> Result<Databases> {
    check_hex(image_id)?;
    let images: Vec<Image> =
        serde_json::from_slice(&bytes(root, "overlay-images/images.json", META)?)?;
    let mut selected = images.iter().filter(|i| i.id == image_id);
    let mut id = selected
        .next()
        .ok_or(Error::Invalid("unknown storage image"))?
        .layer
        .as_str();
    if selected.next().is_some() {
        return Err(Error::Invalid("duplicate image ID"));
    }
    let layers: Vec<Record> =
        serde_json::from_slice(&bytes(root, "overlay-layers/layers.json", META)?)?;
    let mut index = BTreeMap::new();
    for l in &layers {
        if index.insert(l.id.as_str(), l).is_some() {
            return Err(Error::Invalid("duplicate layer ID"));
        }
    }
    let mut visited = BTreeSet::new();
    let mut dirs = vec![];
    while !id.is_empty() {
        check_hex(id)?;
        if !visited.insert(id) {
            return Err(Error::Invalid("layer parent cycle"));
        }
        if dirs.len() >= limits.layers {
            return Err(Error::Limit("layer count"));
        }
        let l = index
            .get(id)
            .ok_or(Error::Invalid("missing parent layer"))?;
        if l.flags.get("incomplete").is_some() {
            return Err(Error::Invalid("incomplete layer"));
        }
        let layer_dir = at(root, &format!("overlay/{id}"))?;
        for feature in ["composefs-data", "diff1"] {
            if child(&layer_dir, OsStr::new(feature))?.is_some() {
                return Err(Error::Unsupported("composefs or additional diff directory"));
            }
        }
        dirs.push(at(&layer_dir, "diff")?);
        id = &l.parent;
    }
    scan_diff_dirs(&dirs, ns, limits)
}
/// Scan Docker's classic overlay2 graph by the full image configuration ID.
/// Chain IDs derive from the configuration's ordered uncompressed diff IDs.
pub fn scan_overlay2(
    root: &File,
    image_id: &str,
    ns: OverlayNamespace,
    limits: Limits,
) -> Result<Databases> {
    check_hex(image_id)?;
    let buf = bytes(
        root,
        &format!("image/overlay2/imagedb/content/sha256/{image_id}"),
        META,
    )?;
    if hex::encode(Sha256::digest(&buf)) != image_id {
        return Err(Error::Digest);
    }
    let config: Config = serde_json::from_slice(&buf)?;
    if config.rootfs.kind != "layers" {
        return Err(Error::Invalid("rootfs type"));
    }
    if config.rootfs.diff_ids.len() > limits.layers {
        return Err(Error::Limit("layer count"));
    }
    let mut chain = String::new();
    let mut dirs = vec![];
    for diff in &config.rootfs.diff_ids {
        let id = sha_id(diff)?;
        chain = if chain.is_empty() {
            id.to_owned()
        } else {
            hex::encode(Sha256::digest(format!("sha256:{chain} {diff}")))
        };
        let base = format!("image/overlay2/layerdb/sha256/{chain}");
        if bytes(root, &format!("{base}/diff"), 80)? != diff.as_bytes() {
            return Err(Error::Invalid("layerdb diff ID"));
        }
        let cache = bytes(root, &format!("{base}/cache-id"), 128)?;
        // Docker-pulled layers and BuildKit snapshots use different opaque IDs.
        if cache.is_empty()
            || !cache
                .iter()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
        {
            return Err(Error::Invalid("cache ID component"));
        }
        let key = std::str::from_utf8(&cache).map_err(|_| Error::Invalid("cache ID"))?;
        dirs.push(at(root, &format!("overlay2/{key}/diff"))?);
    }
    dirs.reverse();
    scan_diff_dirs(&dirs, ns, limits)
}

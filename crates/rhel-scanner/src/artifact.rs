// Design source: bongsu2/crates/bongsu-node-mini/src/{fsroot.rs,lang/binary.rs}
// at f6f9e6aa88d14c5b3fbbe4659a1d458e0d25fedd. Independent implementation.
use std::error::Error;
use std::fs::File;
use std::io::{self, Write};
use std::path::Path;

use serde::Serialize;

#[cfg(target_os = "linux")]
fn open(path: &Path) -> io::Result<File> {
    use rustix::fs::{open, Mode, OFlags};
    use rustix::io::Errno;

    let flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK | OFlags::NOCTTY;
    let fd = match open(path, flags | OFlags::NOATIME, Mode::empty()) {
        Err(Errno::PERM) => open(path, flags, Mode::empty()),
        result => result,
    }?;
    Ok(fd.into())
}

#[cfg(not(target_os = "linux"))]
fn open(path: &Path) -> io::Result<File> {
    File::open(path)
}

#[derive(Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
enum Components {
    Unknown,
    Known {
        metadata: rhel_artifact::RustMetadata,
    },
}

#[derive(Serialize)]
struct Report {
    schema_version: u16,
    #[serde(flatten)]
    components: Components,
}

pub(super) fn report(path: &Path, mut writer: impl Write) -> Result<(), Box<dyn Error>> {
    let file = open(path)?;
    if !file.metadata()?.is_file() {
        return Err(
            io::Error::new(io::ErrorKind::InvalidInput, "expected a regular ELF file").into(),
        );
    }
    let components = match rhel_artifact::rust_metadata(file)? {
        Some(metadata) => Components::Known { metadata },
        None => Components::Unknown,
    };
    serde_json::to_writer(
        &mut writer,
        &Report {
            schema_version: 1,
            components,
        },
    )?;
    writeln!(writer)?;
    Ok(())
}

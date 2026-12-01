//! Opt-in bridge for compare-rpm.sh. Output names are restricted to fixed RPM filenames.
use rhel_container::{
    scan_archive, scan_containers_storage, scan_overlay2, ArchiveFormat, Limits, OverlayNamespace,
};
use std::{
    env,
    fs::{self, File},
    io,
    path::PathBuf,
};

#[test]
#[ignore = "requires an exported test image or a read-only native store"]
fn extract_for_rpm_oracle() -> Result<(), Box<dyn std::error::Error>> {
    let source = File::open(env::var("RHM_INPUT")?)?;
    let format = env::var("RHM_FORMAT")?;
    let files = match format.as_str() {
        "oci" => scan_archive(&mut &source, ArchiveFormat::Oci, Limits::default())?,
        "docker" => scan_archive(&mut &source, ArchiveFormat::DockerSave, Limits::default())?,
        "overlay2" => scan_overlay2(
            &source,
            &env::var("RHM_ID")?,
            OverlayNamespace::Trusted,
            Limits::default(),
        )?,
        "containers-storage" => scan_containers_storage(
            &source,
            &env::var("RHM_ID")?,
            OverlayNamespace::Trusted,
            Limits::default(),
        )?,
        _ => return Err("unknown fixture type".into()),
    };
    let out = PathBuf::from(env::var("RHM_OUTPUT")?);
    fs::create_dir(&out)?;
    let mut dir = None;
    for (path, mut data) in files {
        let parent = path.parent().ok_or("unrooted output")?.to_owned();
        if dir.replace(parent.clone()).is_some_and(|p| p != parent) {
            return Err("multiple physical databases in fixture".into());
        }
        let mut target = File::create_new(out.join(path.file_name().ok_or("missing filename")?))?;
        io::copy(&mut data, &mut target)?;
    }
    if dir.is_none() {
        return Err("missing RPM database".into());
    }
    Ok(())
}

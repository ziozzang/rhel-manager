use rhel_solv::{
    preview_with_worker, Error, HostSnapshot, ModuleContext, Nevra, Preview, RepositorySnapshot,
    RpmMd, Upgrade,
};
use std::collections::{BTreeMap, BTreeSet};

fn pkg(name: &str, epoch: u32, version: &str) -> Nevra {
    Nevra {
        name: name.into(),
        epoch,
        version: version.into(),
        release: "1".into(),
        arch: "noarch".into(),
    }
}

fn primary(packages: &[(&Nevra, &str)]) -> Vec<u8> {
    let mut xml = String::from(
        r#"<metadata xmlns="http://linux.duke.edu/metadata/common" xmlns:rpm="http://linux.duke.edu/metadata/rpm">"#,
    );
    for (p, relation) in packages {
        xml.push_str(&format!(r#"<package type="rpm"><name>{name}</name><arch>{arch}</arch>
          <version epoch="{epoch}" ver="{version}" rel="{release}"/><format>
          <rpm:provides><rpm:entry name="{name}" flags="EQ" epoch="{epoch}" ver="{version}" rel="{release}"/></rpm:provides>
          {relation}</format></package>"#,name=p.name,arch=p.arch,epoch=p.epoch,version=p.version,release=p.release));
    }
    xml.push_str("</metadata>");
    xml.into_bytes()
}

struct Fixture {
    installed: BTreeSet<Nevra>,
    primary: Vec<u8>,
    locks: BTreeMap<String, BTreeSet<Nevra>>,
    fixes: Option<BTreeSet<Nevra>>,
    active: BTreeSet<String>,
    modules: Vec<ModuleContext>,
    installed_primary: Option<Vec<u8>>,
    installonly: BTreeSet<String>,
}
impl Fixture {
    fn new() -> Self {
        let old = pkg("app", 1, "99");
        let new = pkg("app", 2, "3");
        Self {
            primary: primary(&[(&old, ""), (&new, "")]),
            installed: [old].into(),
            locks: BTreeMap::new(),
            fixes: None,
            active: BTreeSet::new(),
            modules: vec![],
            installed_primary: None,
            installonly: BTreeSet::new(),
        }
    }
    fn query(&self, target: Upgrade<'_>) -> Result<Preview, Error> {
        self.query_with_worker(
            std::path::Path::new(env!("CARGO_BIN_EXE_rhel-solv-worker")),
            target,
        )
    }
    fn query_with_worker(
        &self,
        path: &std::path::Path,
        target: Upgrade<'_>,
    ) -> Result<Preview, Error> {
        let md = |primary| RpmMd {
            primary,
            filelists: None,
        };
        preview_with_worker(
            path,
            &HostSnapshot {
                id: "a",
                architecture: "x86_64",
                installed: &self.installed,
                installed_metadata: self.installed_primary.as_deref().map(md),
                active_modules: &self.active,
                installonly_names: &self.installonly,
                versionlocks: &self.locks,
            },
            &RepositorySnapshot {
                id: "b",
                metadata: md(&self.primary),
                security_fixes: self.fixes.as_ref(),
                modules: &self.modules,
            },
            target,
            false,
        )
    }
}

#[test]
fn exact_upgrade_observes_rpm_epoch_and_emits_both_sides() {
    let result = Fixture::new()
        .query(Upgrade::Exact(&pkg("app", 2, "3")))
        .unwrap();
    let rows: Vec<_> = result
        .changes
        .iter()
        .map(|c| format!("{} {}", c.kind, c.package))
        .collect();
    assert_eq!(
        rows,
        ["upgrade app-2:3-1.noarch", "upgraded app-1:99-1.noarch"]
    );
    assert_eq!(
        (result.host_id.as_str(), result.snapshot_id.as_str()),
        ("a", "b")
    );
}

#[test]
fn versionlock_masks_targets_before_solving() {
    let mut f = Fixture::new();
    f.locks.insert("app".into(), f.installed.clone());
    assert!(f.query(Upgrade::Package("app")).unwrap().changes.is_empty());
    assert!(matches!(
        f.query(Upgrade::Exact(&pkg("app", 2, "3"))),
        Err(Error::Input(_))
    ));
}

#[test]
fn missing_installed_headers_require_rollback_metadata() {
    let mut f = Fixture::new();
    f.primary = primary(&[(&pkg("app", 2, "3"), "")]);
    assert!(matches!(
        f.query(Upgrade::Package("app")),
        Err(Error::Input(_))
    ));
    f.installed_primary = Some(primary(&[(&pkg("app", 1, "99"), "")]));
    assert_eq!(f.query(Upgrade::Package("app")).unwrap().changes.len(), 2);
}

#[test]
fn duplicate_nevra_is_ambiguous() {
    let mut f = Fixture::new();
    let p = pkg("app", 1, "99");
    f.primary = primary(&[(&p, ""), (&p, "")]);
    assert!(matches!(
        f.query(Upgrade::Package("app")),
        Err(Error::Input(_))
    ));
}

#[test]
fn corrupt_xml_wrong_document_and_doctype_are_rejected() {
    let mut f = Fixture::new();
    f.installed.clear();
    f.fixes = Some(BTreeSet::new());
    for bytes in [
        b"<metadata".as_slice(),
        b"<other/>",
        br#"<metadata xmlns="wrong"/>"#,
        br#"<!DOCTYPE metadata><metadata xmlns="http://linux.duke.edu/metadata/common"/>"#,
        br#"<metadata xmlns="http://linux.duke.edu/metadata/common">"#,
    ] {
        f.primary = bytes.into();
        assert!(matches!(f.query(Upgrade::Security), Err(Error::Input(_))));
    }
}

#[test]
fn missing_module_or_missing_updateinfo_is_reported() {
    let mut f = Fixture::new();
    assert!(matches!(f.query(Upgrade::Security), Err(Error::Input(_))));
    f.active.insert("gone:stable:1:ctx:x86_64".into());
    assert!(matches!(
        f.query(Upgrade::Package("app")),
        Err(Error::Input(_))
    ));
}

#[test]
fn superseded_security_build_uses_latest_available_fix() {
    let mut f = Fixture::new();
    f.fixes = Some([pkg("app", 1, "98"), pkg("app", 2, "1"), pkg("app", 2, "5")].into());
    assert_eq!(f.query(Upgrade::Security).unwrap().changes.len(), 2);
    f.fixes = Some([pkg("app", 2, "5")].into());
    assert!(f.query(Upgrade::Security).unwrap().changes.is_empty());
}

#[test]
fn exact_request_does_not_downgrade_or_install_a_missing_name() {
    let mut f = Fixture::new();
    f.installed = [pkg("app", 2, "3")].into();
    assert!(matches!(
        f.query(Upgrade::Exact(&pkg("app", 1, "99"))),
        Err(Error::Input(_))
    ));
    assert!(matches!(
        f.query(Upgrade::Package("uninstalled")),
        Err(Error::Input(_))
    ));
}

#[test]
fn rich_dependency_uses_available_alternative() {
    let mut f = Fixture::new();
    let helper = pkg("helper", 0, "1");
    f.primary = primary(&[
        (&pkg("app", 1, "99"), ""),
        (
            &pkg("app", 2, "3"),
            r#"<rpm:requires><rpm:entry name="(helper or absent)"/></rpm:requires>"#,
        ),
        (&helper, ""),
    ]);
    let preview = f.query(Upgrade::Package("app")).unwrap();
    assert!(preview
        .changes
        .iter()
        .any(|c| c.kind == "install" && c.package == helper));
}

#[test]
fn installonly_change_needs_running_kernel_retention_policy() {
    let mut f = Fixture::new();
    f.installonly.insert("app".into());
    assert!(
        matches!(f.query(Upgrade::Package("app")),Err(Error::InstallOnly(name)) if name=="app")
    );
}

#[test]
fn locked_nevra_is_not_replaced_by_another_name() {
    let mut f = Fixture::new();
    let kept = pkg("kept", 0, "1");
    let replacement = pkg("replacement", 0, "1");
    f.primary = primary(&[
        (&pkg("app", 1, "99"), ""),
        (
            &pkg("app", 2, "3"),
            r#"<rpm:requires><rpm:entry name="replacement"/></rpm:requires>"#,
        ),
        (&kept, ""),
        (
            &replacement,
            r#"<rpm:obsoletes><rpm:entry name="kept"/></rpm:obsoletes>"#,
        ),
    ]);
    f.installed.insert(kept.clone());
    assert!(f
        .query(Upgrade::Package("app"))
        .unwrap()
        .changes
        .iter()
        .any(|c| c.package == replacement));
    f.locks.insert(kept.name.clone(), [kept].into());
    assert!(matches!(
        f.query(Upgrade::Package("app")),
        Err(Error::Conflict(_))
    ));
}

#[test]
fn lock_on_replacement_cannot_cancel_lock_on_replaced_package() {
    let mut f = Fixture::new();
    let old = pkg("app", 1, "99");
    let new = pkg("successor", 0, "1");
    f.primary = primary(&[
        (&old, ""),
        (
            &new,
            r#"<rpm:obsoletes><rpm:entry name="app"/></rpm:obsoletes>"#,
        ),
    ]);
    f.locks.insert(old.name.clone(), [old].into());
    f.locks.insert(new.name.clone(), [new].into());
    assert!(f.query(Upgrade::Package("app")).unwrap().changes.is_empty());
}

#[test]
fn missing_advisory_target_is_still_validated() {
    let mut f = Fixture::new();
    f.fixes = Some([pkg("bad name", 0, "1")].into());
    assert!(matches!(f.query(Upgrade::Security), Err(Error::Input(_))));
}

#[test]
fn foreign_exact_target_is_rejected() {
    let mut f = Fixture::new();
    let mut old = pkg("app", 0, "1");
    old.arch = "aarch64".into();
    let mut new = old.clone();
    new.version = "2".into();
    f.primary = primary(&[(&old, ""), (&new, "")]);
    f.installed = [old].into();
    assert!(matches!(
        f.query(Upgrade::Exact(&new)),
        Err(Error::Input(_))
    ));
}

#[test]
fn installonly_reports_retention_even_with_old_version_required() {
    let mut f = Fixture::new();
    let old = pkg("kernel", 0, "1");
    let new = pkg("kernel", 0, "2");
    let user = pkg("driver", 0, "1");
    f.primary = primary(&[
        (&old, ""),
        (&new, ""),
        (
            &user,
            r#"<rpm:requires><rpm:entry name="kernel" flags="EQ" ver="1" rel="1"/></rpm:requires>"#,
        ),
    ]);
    f.installed = [old, user].into();
    f.installonly.insert("kernel".into());
    assert!(
        matches!(f.query(Upgrade::Package("kernel")),Err(Error::InstallOnly(name)) if name=="kernel")
    );
}

#[test]
fn resource_limits_leave_the_next_preview_usable() {
    let mut f = Fixture::new();
    f.primary = vec![b' '; (128 << 20) + 1];
    assert!(matches!(f.query(Upgrade::Security), Err(Error::Limit)));
    f = Fixture::new();
    f.installonly = (0..100_001).map(|i| i.to_string()).collect();
    assert!(matches!(f.query(Upgrade::Security), Err(Error::Limit)));
    assert!(Fixture::new().query(Upgrade::Package("app")).is_ok());
}

#[cfg(target_env = "musl")]
#[test]
fn worker_is_a_fully_static_elf() {
    for (option, forbidden) in [("-d", "NEEDED"), ("-l", "INTERP")] {
        let output = std::process::Command::new("readelf")
            .args([option, env!("CARGO_BIN_EXE_rhel-solv-worker")])
            .output()
            .unwrap();
        assert!(output.status.success());
        assert!(!String::from_utf8(output.stdout)
            .unwrap()
            .contains(forbidden));
    }
}

#[test]
fn missing_worker_reports_operating_system_reason() {
    let missing = std::path::Path::new("/nonexistent/rhel-manager-worker");
    assert!(matches!(
        Fixture::new().query_with_worker(missing, Upgrade::Package("app")),
        Err(Error::WorkerStart(2))
    ));
}

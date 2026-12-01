// The fixture and observations are made by tests/oracle/rocky.py inside Rocky Linux 9.
use rhel_solv::{
    preview_with_worker, Error, HostSnapshot, ModuleContext, Nevra, RepositorySnapshot, RpmMd,
    Upgrade,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::PathBuf,
};

fn nevra(s: &str) -> Nevra {
    let (n, rest) = s.split_once(':').unwrap();
    let (name, epoch) = n.rsplit_once('-').unwrap();
    let (vr, arch) = rest.rsplit_once('.').unwrap();
    let (version, release) = vr.rsplit_once('-').unwrap();
    Nevra {
        name: name.into(),
        epoch: epoch.parse().unwrap(),
        version: version.into(),
        release: release.into(),
        arch: arch.into(),
    }
}

#[test]
#[ignore = "requires the Rocky DNF oracle fixture or Docker"]
fn differential() {
    let scratch = tempfile::tempdir().unwrap();
    let root = std::env::var_os("RHM_DNF_ORACLE")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            let status = std::process::Command::new("sh")
                .args(["tests/oracle/generate.sh"])
                .arg(scratch.path())
                .status()
                .unwrap();
            assert!(status.success(), "Rocky 9 observation generation failed");
            scratch.path().to_owned()
        });
    let primary = fs::read(root.join("primary.xml")).unwrap();
    let filelists = fs::read(root.join("filelists.xml")).unwrap();
    let fixes = fs::read_to_string(root.join("security.txt"))
        .unwrap()
        .lines()
        .map(nevra)
        .collect();
    let mut modules = BTreeMap::<String, ModuleContext>::new();
    for line in fs::read_to_string(root.join("modules.tsv"))
        .unwrap()
        .lines()
    {
        let (id, artifact) = line.split_once('\t').unwrap();
        let m = modules.entry(id.into()).or_insert_with(|| ModuleContext {
            id: id.into(),
            ..Default::default()
        });
        if id == "demo:stable:1:cafe:x86_64" {
            m.demodularized.insert("rhm-demod".into());
        }
        m.artifacts.insert(nevra(artifact));
    }
    let modules: Vec<_> = modules.into_values().collect();
    let repo = RepositorySnapshot {
        id: "fixture",
        metadata: RpmMd {
            primary: &primary,
            filelists: Some(&filelists),
        },
        security_fixes: Some(&fixes),
        modules: &modules,
    };
    let exact = nevra("rhm-arch-1:2-1.x86_64");
    let installed_primary = fs::read(root.join("installed-primary.xml")).unwrap();
    let installed_files = fs::read(root.join("installed-filelists.xml")).unwrap();
    for (name, upgrade) in [
        ("security", Upgrade::Security),
        ("package", Upgrade::Package("rhm-tool")),
        ("module", Upgrade::Package("rhm-mod")),
        ("provider", Upgrade::Package("rhm-provider")),
        ("demod", Upgrade::Package("rhm-demod")),
        ("exact", Upgrade::Exact(&exact)),
        ("obsolete", Upgrade::Package("rhm-client")),
        ("locked", Upgrade::Package("rhm-client")),
        ("double-lock", Upgrade::Package("rhm-client")),
        ("strict-lock", Upgrade::Package("rhm-client")),
        ("conflict", Upgrade::Package("rhm-breaker")),
        ("erase", Upgrade::Package("rhm-breaker")),
    ] {
        let dir = root.join(name);
        let installed = fs::read_to_string(dir.join("installed.txt"))
            .unwrap()
            .lines()
            .map(nevra)
            .collect();
        let mut active = BTreeSet::new();
        if matches!(name, "module" | "demod" | "provider") {
            active.insert("demo:stable:1:cafe:x86_64".into());
        }
        let mut locks = BTreeMap::new();
        if matches!(name, "locked" | "double-lock" | "strict-lock") {
            for p in ["rhm-kept-0:1-1.noarch", "rhm-replacement-0:1-1.noarch"]
                .into_iter()
                .take(if name == "locked" { 1 } else { 2 })
            {
                let p = nevra(p);
                locks.insert(p.name.clone(), [p].into());
            }
        }
        let host = HostSnapshot {
            id: "test-host",
            architecture: "x86_64",
            installed: &installed,
            installed_metadata: (name == "exact").then_some(RpmMd {
                primary: &installed_primary,
                filelists: Some(&installed_files),
            }),
            active_modules: &active,
            installonly_names: &BTreeSet::new(),
            versionlocks: &locks,
        };
        if name == "package" {
            let without_files = RepositorySnapshot {
                metadata: RpmMd {
                    primary: &primary,
                    filelists: None,
                },
                ..repo
            };
            assert!(matches!(
                preview_with_worker(
                    std::path::Path::new(env!("CARGO_BIN_EXE_rhel-solv-worker")),
                    &host,
                    &without_files,
                    Upgrade::Package("rhm-tool"),
                    false
                ),
                Err(Error::Conflict(_))
            ));
        }
        let result = preview_with_worker(
            std::path::Path::new(env!("CARGO_BIN_EXE_rhel-solv-worker")),
            &host,
            &repo,
            upgrade,
            name == "erase",
        );
        if matches!(name, "locked" | "strict-lock" | "double-lock") {
            assert!(
                matches!(result, Err(Error::Conflict(_))),
                "{name}: {result:?}"
            );
            if name == "double-lock" {
                let rows = fs::read_to_string(dir.join("rows.tsv")).unwrap();
                assert!(rows.contains("obsoleted\trhm-kept-") && rows.contains("rhm-replacement-"));
                println!("{name}: stock DNF permits the replacement; strict host lock rejects it");
            } else {
                assert!(fs::read_to_string(dir.join("dnf.log"))
                    .unwrap()
                    .contains("filtered out"));
                println!("{name}: DNF and preview both reject");
            }
            continue;
        }
        if name == "conflict" {
            assert!(fs::read_to_string(dir.join("dnf.log"))
                .unwrap()
                .contains("conflicts with"));
            let Err(Error::Conflict(problems)) = result else {
                panic!("expected conflict, got {result:?}")
            };
            assert!(
                problems
                    .iter()
                    .flatten()
                    .any(|r| r.description.contains("rhm-blocker")
                        && r.description.contains("conflict")),
                "{problems:?}"
            );
            println!(
                "conflict: DNF and preview both reject; {} rule group(s)",
                problems.len()
            );
            continue;
        }
        let preview = result.unwrap();
        let got: BTreeSet<_> = preview
            .changes
            .iter()
            .map(|r| format!("{}\t{}", r.kind, r.package))
            .collect();
        let file = fs::read_to_string(dir.join("rows.tsv")).unwrap();
        let expected: BTreeSet<_> = file.lines().map(str::to_owned).collect();
        assert_eq!(expected.len(), file.lines().count(), "duplicate DNF rows");
        assert_eq!(expected, got, "{name}");
        assert_eq!(
            preview
                .dnf_preflight_hash
                .map(|b| format!("{b:02x}"))
                .concat(),
            fs::read_to_string(dir.join("sha256")).unwrap().trim(),
            "{name} DNF hash"
        );
        println!("{name}: {} rows, 0 differences", got.len());
    }
}

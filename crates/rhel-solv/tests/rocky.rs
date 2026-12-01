// The fixture and observations are made by tests/oracle/rocky.py inside Rocky Linux 9.
use rhel_solv::{
    preview, Error, HostSnapshot, ModuleContext, Nevra, RepositorySnapshot, RpmMd, Upgrade,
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
#[ignore = "requires real Rocky 9 DNF transaction observations"]
fn differential() {
    let root = PathBuf::from(std::env::var_os("RHM_DNF_ORACLE").expect("set RHM_DNF_ORACLE"));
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
    for (name, upgrade) in [
        ("security", Upgrade::Security),
        ("package", Upgrade::Package("rhm-tool")),
        ("module", Upgrade::Package("rhm-mod")),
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
        if name == "module" {
            active.insert("demo:stable:1:cafe:x86_64".into());
        }
        let host = HostSnapshot {
            id: "test-host",
            architecture: "x86_64",
            installed: &installed,
            installed_metadata: None,
            active_modules: &active,
            installonly_names: &BTreeSet::new(),
            versionlocks: &BTreeMap::new(),
        };
        let result = preview(&host, &repo, upgrade, name == "erase");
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

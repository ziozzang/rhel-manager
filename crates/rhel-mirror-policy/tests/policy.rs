use rhel_mirror_policy::{resolve, Plan, Policy, Repository, Transaction};
use std::collections::BTreeSet;
use std::path::Path;

fn repository() -> Repository {
    Repository {
        id: "test".into(),
        primary: Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/synthetic.xml"),
    }
}
fn rule(kind: &str, id: &str, name: &str, select: &str) -> String {
    format!("[[{kind}]]\nid='{id}'\nrepo='t*'\nname='{name}'\nselect={{ {select} }}\n")
}
fn plan(rules: &str, weak: bool) -> Plan {
    let policy = Policy::from_toml(&format!(
        "architecture='x86_64'\nweak_dependencies={weak}\n{rules}"
    ))
    .unwrap();
    resolve(&policy, &[repository()]).unwrap()
}
fn names(p: &Plan) -> BTreeSet<&str> {
    p.selected
        .values()
        .map(|s| s.package.name.as_str())
        .collect()
}

#[test]
fn versioned_virtual_files_rich_cycles_and_backtracking() {
    let p = plan(&rule("include", "application", "app", "kind='all'"), false);
    assert!(p.is_complete());
    assert_eq!(
        names(&p),
        BTreeSet::from([
            "app",
            "api-impl",
            "both",
            "codec-b",
            "cycle-a",
            "cycle-b",
            "extras",
            "file-owner",
            "mandatory",
            "trigger"
        ])
    );
    let provider = p
        .selected
        .values()
        .find(|s| s.package.name == "api-impl")
        .unwrap();
    assert_eq!(String::from(provider.package.evr.clone()), "0:2-1");
    let weak_plan = plan(&rule("include", "application", "app", "kind='all'"), true);
    assert!(weak_plan.is_complete());
    assert_eq!(
        names(&weak_plan)
            .difference(&names(&p))
            .copied()
            .collect::<BTreeSet<_>>(),
        BTreeSet::from(["addon", "help", "help-index"])
    );
}

#[test]
fn exclusions_and_conflicts_are_hard_failures() {
    let rules = rule("include", "application", "app", "kind='all'")
        + &rule("exclude", "no-file", "file-*", "kind='all'");
    for (rules, needle) in [
        (rules, "/usr/bin/tool"),
        (
            rule("include", "conflict", "conflict-root", "kind='all'"),
            "conflicts",
        ),
    ] {
        let p = plan(&rules, false);
        assert!(!p.is_complete());
        let [Transaction::Unresolved { problems, .. }] = p.transactions.as_slice() else {
            panic!("expected one failed root")
        };
        assert!(problems.iter().any(|s| s.contains(needle)), "{problems:?}");
        assert_eq!(p.selected.len(), 1);
    }
}

#[test]
fn ranking_and_rule_union_with_hard_exclusions() {
    let rules = rule(
        "exclude",
        "bad-build",
        "series",
        "kind='exact', evr='13.10.1-1'",
    ) + &rule(
        "include",
        "all-patches",
        "ser?es",
        "kind='prefix', series='12.9'",
    ) + &rule(
        "include",
        "minor",
        "series",
        "kind='range', min='13.2', max='13.3'",
    ) + &rule("include", "recent", "series", "kind='latest-n', count=2")
        + &rule(
            "include",
            "major",
            "series",
            "kind='latest-in-series', series='13'",
        )
        + &rule("include", "exact", "series", "kind='exact', evr='12.9'");
    let p = plan(&rules, false);
    assert!(p.is_complete());
    let selected: std::collections::BTreeMap<_, _> = p
        .selected
        .values()
        .map(|s| (String::from(s.package.evr.clone()), s.rules.clone()))
        .collect();
    assert_eq!(selected.len(), 6);
    assert_eq!(selected["0:12.9-1"], ["all-patches", "exact"]);
    assert_eq!(selected["0:13.10^git-1"], ["recent", "major"]);
    assert_eq!(selected["0:13.10-1"], ["recent"]);
    assert_eq!(selected["0:13.2.1-1"], ["minor"]);
}
#[test]
fn validates_policy_and_unmatched_rules() {
    let base = "architecture='x86_64'\n";
    for selector in [
        "kind='prefix', series='13.'",
        "kind='range', min='2', max='1'",
        "kind='latest-n', count=0",
        "kind='exact', evr='x:1'",
        "kind='all', typo=true",
    ] {
        assert!(
            Policy::from_toml(&(base.to_string() + &rule("include", "r", "a", selector))).is_err()
        );
    }
    let r = rule("include", "r", "unknown", "kind='all'");
    assert!(Policy::from_toml(&(base.to_string() + &r + &r)).is_err());
    let p = plan(&r, false);
    assert!(!p.is_complete());
    assert_eq!(p.unmatched_rules, ["r"]);
    assert!(p.selected.is_empty());
}

#[test]
fn dependency_cannot_restore_a_discarded_managed_version() {
    let rules = rule("include", "application", "app", "kind='all'")
        + &rule("include", "api", "api-impl", "kind='exact', evr='3-1'");
    let p = plan(&rules, false);
    assert_eq!(p.transactions.len(), 2);
    assert!(p
        .transactions
        .iter()
        .all(|t| matches!(t, Transaction::Unresolved { .. })));
    assert_eq!(p.selected.len(), 2);
    assert!(p
        .selected
        .values()
        .all(|s| String::from(s.package.evr.clone()) != "0:2-1"));
}

#[test]
fn rejects_wrong_metadata_even_if_another_repo_matches() {
    let policy = Policy::from_toml(
        &("architecture='x86_64'\n".to_owned() + &rule("include", "app", "app", "kind='all'")),
    )
    .unwrap();
    let wrong = Repository {
        id: "wrong".into(),
        primary: repository()
            .primary
            .parent()
            .unwrap()
            .join("baseos/repodata/repomd.xml"),
    };
    assert!(resolve(&policy, &[repository(), wrong]).is_err());
}

#[test]
fn yaml_uses_the_same_rules() {
    let p = Policy::from_yaml("architecture: x86_64\ninclude:\n  - id: chosen\n    name: series\n    repo: test\n    select: {kind: exact, evr: '12.9-1'}").unwrap();
    let r = resolve(&p, &[repository()]).unwrap();
    assert!(r.is_complete());
    assert_eq!(r.selected.len(), 1);
    assert_eq!(r.selected.values().next().unwrap().rules, ["chosen"]);
}

#[test]
fn modular_repository_needs_target_visibility_even_when_a_root_matches() {
    use rhel_mirror_policy::{resolve_with_metadata, RepositoryMetadata};
    let temp = tempfile::tempdir().unwrap();
    let mut repo = repository();
    let primary = temp.path().join("primary.xml");
    std::fs::copy(&repo.primary, &primary).unwrap();
    repo.primary = primary;
    std::fs::write(
        temp.path().join("repomd.xml"),
        "<repomd><data type='modules'/></repomd>",
    )
    .unwrap();
    let policy = Policy::from_toml(
        &("architecture='x86_64'\n".to_owned() + &rule("include", "app", "app", "kind='all'")),
    )
    .unwrap();
    let repos = [repo];
    assert!(resolve(&policy, &repos)
        .unwrap_err()
        .to_string()
        .contains("DNF visibility"));
    // Include the root and its selected closure, then hide its sole file provider.
    let baseline = plan(&rule("include", "app", "app", "kind='all'"), false);
    assert!(baseline.is_complete());
    let visible: BTreeSet<_> = baseline
        .selected
        .values()
        .map(|s| s.package.checksum.clone())
        .collect();
    let file_owner = baseline
        .selected
        .values()
        .find(|s| s.package.name == "file-owner")
        .unwrap();
    let solve = |visible_checksums| {
        let metadata = [(
            "test".into(),
            RepositoryMetadata {
                visible_checksums: Some(visible_checksums),
                ..Default::default()
            },
        )]
        .into();
        resolve_with_metadata(&policy, &repos, &metadata).unwrap()
    };
    assert!(solve(visible.clone()).is_complete());
    let mut restricted = visible;
    assert!(restricted.remove(&file_owner.package.checksum));
    let blocked = solve(restricted);
    assert_eq!(names(&blocked), BTreeSet::from(["app"]));
    assert!(blocked.unmatched_rules.is_empty());
    assert!(
        matches!(blocked.transactions.as_slice(), [Transaction::Unresolved { problems, .. }] if problems.iter().any(|p| p.contains("/usr/bin/tool")))
    );
    assert!(!blocked.is_complete());
    assert_eq!(solve(BTreeSet::new()).unmatched_rules, ["app"]);
}

#[test]
fn file_dependency_from_supplemental_metadata_reaches_solver() {
    use rhel_mirror_policy::{resolve_with_metadata, RepositoryMetadata};
    let dir = tempfile::tempdir().unwrap();
    let mut repo = repository();
    let source = std::fs::read_to_string(&repo.primary).unwrap();
    let id = source
        .split("<name>file-owner</name>")
        .nth(1)
        .unwrap()
        .split("pkgid=\"YES\">")
        .nth(1)
        .unwrap()
        .split('<')
        .next()
        .unwrap();
    let filelists = dir.path().join("filelists.xml");
    std::fs::write(&filelists,format!(r#"<filelists xmlns="http://linux.duke.edu/metadata/filelists" packages="1"><package pkgid="{id}" name="file-owner" arch="x86_64"><version epoch="0" ver="1" rel="1"/><file>/opt/test/data</file></package></filelists>"#)).unwrap();
    repo.primary = dir.path().join("primary.xml");
    std::fs::write(
        &repo.primary,
        source.replace("name=\"/usr/bin/tool\"", "name=\"/opt/test/data\""),
    )
    .unwrap();
    let policy = Policy::from_toml(
        &("architecture='x86_64'\n".to_owned() + &rule("include", "app", "app", "kind='all'")),
    )
    .unwrap();
    let repos = [repo];
    assert!(!resolve(&policy, &repos).unwrap().is_complete());
    let meta = [(
        "test".into(),
        RepositoryMetadata {
            filelists: Some(filelists),
            ..Default::default()
        },
    )]
    .into();
    assert!(resolve_with_metadata(&policy, &repos, &meta)
        .unwrap()
        .is_complete());
}

#[test]
fn decoded_gzip_budget_applies_before_native_parsing() {
    let module = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/solver.py");
    let check = r#"import gzip, runpy, sys, tempfile
decode = runpy.run_path(sys.argv[1])["decoded_file"]
with tempfile.NamedTemporaryFile(suffix=".gz") as f:
    f.write(gzip.compress(b"x" * 1025))
    f.flush()
    try:
        with decode(f.name, 1024):
            raise AssertionError("over-budget data reached reader")
    except ValueError as e:
        assert "decompression limit" in str(e)
    with decode(f.name, 1025) as path:
        assert len(open(path, "rb").read()) == 1025
"#;
    let py = if std::path::Path::new("/usr/libexec/platform-python").exists() {
        "/usr/libexec/platform-python"
    } else {
        "/usr/bin/python3"
    };
    assert!(std::process::Command::new(py)
        .args(["-I", "-c", check])
        .arg(module)
        .status()
        .unwrap()
        .success());
}

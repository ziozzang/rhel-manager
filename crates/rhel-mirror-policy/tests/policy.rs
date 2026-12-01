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

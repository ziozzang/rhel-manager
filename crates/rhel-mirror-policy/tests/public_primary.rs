//! Offline oracle cases. The fixture digests and transaction sets are checked by oracle.py.
use rhel_mirror_policy::{resolve, Policy, Repository, Transaction};
use std::{fs, path::PathBuf};

fn repos() -> Vec<Repository> {
    ["cuda", "baseos", "appstream"]
        .into_iter()
        .map(|id| {
            let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures")
                .join(id)
                .join("repodata");
            let primary = fs::read_dir(dir)
                .unwrap()
                .map(|e| e.unwrap().path())
                .find(|p| p.extension().is_some_and(|e| e == "gz"))
                .unwrap();
            Repository {
                id: id.into(),
                primary,
            }
        })
        .collect()
}

#[test]
fn cuda_roots_and_cross_repo_closure() {
    let repositories = repos();
    for (case, policy) in [
        ("cuda", include_str!("../examples/cuda.toml")),
        ("components", include_str!("fixtures/components.toml")),
    ] {
        let plan = resolve(&Policy::from_toml(policy).unwrap(), &repositories).unwrap();
        let (expected, complete) = if case == "cuda" {
            (7, false)
        } else {
            (2, true)
        };
        assert_eq!(plan.transactions.len(), expected);
        assert_eq!(plan.is_complete(), complete);
        for t in &plan.transactions {
            match t {
                Transaction::Unresolved { problems, .. } => {
                    assert!(problems.iter().any(|s| s.contains("nothing provides")))
                }
                Transaction::Solved { decisions, .. } => {
                    assert!(complete);
                    assert!(decisions
                        .iter()
                        .any(|d| d.parent.is_some() && d.reason.contains("/bin/sh")));
                    assert!(decisions
                        .iter()
                        .all(|d| plan.selected.contains_key(&d.package)));
                }
            }
        }
        if let Some(dir) = std::env::var_os("MIRROR_ORACLE_OUT") {
            let file = fs::File::create(PathBuf::from(dir).join(format!("{case}.json"))).unwrap();
            serde_json::to_writer(file, &plan).unwrap();
        }
    }
}

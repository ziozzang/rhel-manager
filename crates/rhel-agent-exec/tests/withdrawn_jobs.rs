use rhel_agent_exec::{execute_patch_job, ExecutionConfig};
use rhel_core::json::{obj, JsonValue};
use rhel_core::model::PackageJob;

// AGT-10, PATCH-05: an old controller may still send a withdrawn action.
#[test]
fn stale_actions_are_rejected_at_dispatch() -> std::io::Result<()> {
    let root = tempfile::tempdir()?;
    let config = ExecutionConfig {
        simulate_root: true,
        rpmdb_path: None,
        proc_root: root.path().to_owned(),
    };
    for action in ["deep-search", "patch-external"] {
        let job = PackageJob::from_json(&obj(vec![("action", JsonValue::String(action.into()))]));
        let result = execute_patch_job(&job, None, None, &config);
        assert_eq!(result.exit_code, 2);
        assert_eq!(result.status, "failed");
        assert!(result
            .verification
            .summary
            .contains("unsupported job action"));
        assert!(result.updated_scan.is_none());
        assert!(result.pending_services.is_empty());
    }
    Ok(())
}

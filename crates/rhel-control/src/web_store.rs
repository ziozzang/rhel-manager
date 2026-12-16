//! Shared SQLite persistence helper for web control-plane state (`control-web.sqlite`).
//! Persists administrators, host assignments, bootstrap enrollment tokens, enrolled agents,
//! and agent snapshot history across server restarts.

use std::fs::{self, OpenOptions};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rusqlite::Connection;

use crate::admins::AdminStore;
use crate::auth::AuthStore;
use crate::host_meta::HostMetaStore;
use crate::node_ops::NodeOpsStore;
use crate::patch_policy::PatchPolicyStore;
use crate::snapshots::AgentSnapshotStore;
use crate::vuln_review::VulnReviewStore;

/// Opens or creates the shared `control-web.sqlite` database with `0600` permissions,
/// WAL journaling, and initialized schema tables.
pub fn open_control_web_connection(
    path: impl AsRef<Path>,
) -> Result<Arc<Mutex<Connection>>, String> {
    let path = path.as_ref();
    let conn = if path == Path::new(":memory:") {
        Connection::open_in_memory().map_err(|e| format!("open in-memory control-web db: {e}"))?
    } else {
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)
                .map_err(|e| format!("create state directory {}: {e}", parent.display()))?;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .mode(0o600)
                .open(path)
                .map_err(|e| format!("open {}: {e}", path.display()))?;
            file.set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(|e| format!("chmod 0600 {}: {e}", path.display()))?;
        }
        #[cfg(not(unix))]
        {
            let _ = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(path)
                .map_err(|e| format!("open {}: {e}", path.display()))?;
        }
        Connection::open(path).map_err(|e| format!("open sqlite {}: {e}", path.display()))?
    };

    conn.busy_timeout(Duration::from_secs(10))
        .map_err(|e| format!("set busy_timeout: {e}"))?;
    conn.execute_batch(
        "PRAGMA foreign_keys = ON;
         PRAGMA journal_mode = WAL;
         PRAGMA synchronous = FULL;",
    )
    .map_err(|e| format!("init sqlite pragmas: {e}"))?;

    #[cfg(unix)]
    if path != Path::new(":memory:") {
        use std::os::unix::fs::PermissionsExt;
        let path_str = path.to_string_lossy();
        for suffix in ["", "-wal", "-shm"] {
            let candidate = format!("{path_str}{suffix}");
            match fs::set_permissions(&candidate, fs::Permissions::from_mode(0o600)) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound && !suffix.is_empty() => {}
                Err(e) => return Err(format!("chmod 0600 {candidate}: {e}")),
                Ok(()) => {}
            }
        }
    }

    init_schema(&conn)?;
    Ok(Arc::new(Mutex::new(conn)))
}

fn init_schema(conn: &Connection) -> Result<(), String> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS web_sequences (
            name TEXT PRIMARY KEY,
            val INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS web_admins (
            admin_id TEXT PRIMARY KEY,
            username TEXT NOT NULL UNIQUE,
            display_name TEXT NOT NULL,
            email TEXT NOT NULL,
            role TEXT NOT NULL,
            api_key_hash TEXT NOT NULL,
            created_at INTEGER NOT NULL,
            active INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS web_host_assignments (
            host_key TEXT PRIMARY KEY,
            admin_username TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS web_enrollment_tokens (
            token_hash TEXT PRIMARY KEY,
            label TEXT NOT NULL,
            default_admin TEXT NOT NULL,
            default_owner TEXT NOT NULL DEFAULT '',
            default_tags_json TEXT NOT NULL DEFAULT '[]',
            expires_at INTEGER NOT NULL,
            remaining_uses INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS web_agents (
            agent_id TEXT PRIMARY KEY,
            hostname TEXT NOT NULL,
            token_hash TEXT NOT NULL,
            os_name TEXT NOT NULL,
            os_version TEXT NOT NULL,
            arch TEXT NOT NULL,
            kernel TEXT NOT NULL DEFAULT '',
            meta_json TEXT NOT NULL,
            assigned_admin TEXT NOT NULL,
            owner TEXT NOT NULL DEFAULT '',
            root_capable INTEGER NOT NULL,
            service_mode TEXT NOT NULL DEFAULT 'unknown',
            reboot_required INTEGER NOT NULL,
            pending_services_json TEXT NOT NULL,
            enrolled_at INTEGER NOT NULL,
            last_seen INTEGER NOT NULL,
            last_scan_at INTEGER,
            revoked INTEGER NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_web_agents_hostname ON web_agents(hostname);

        CREATE TABLE IF NOT EXISTS web_agent_snapshots (
            snapshot_id TEXT PRIMARY KEY,
            agent_id TEXT NOT NULL,
            hostname TEXT NOT NULL,
            os_name TEXT NOT NULL,
            os_version TEXT NOT NULL,
            arch TEXT NOT NULL,
            kernel TEXT NOT NULL,
            scanned_at INTEGER NOT NULL,
            scanned_at_iso TEXT NOT NULL,
            scanner_version TEXT NOT NULL,
            state_hash TEXT NOT NULL,
            package_count INTEGER NOT NULL,
            bad_blobs INTEGER NOT NULL,
            process_count INTEGER NOT NULL,
            service_count INTEGER NOT NULL,
            mapped_libs_count INTEGER NOT NULL,
            listener_count INTEGER NOT NULL,
            raw_rpmdb_path TEXT NOT NULL,
            raw_rpmdb_sha256 TEXT NOT NULL,
            raw_rpmdb_bytes INTEGER NOT NULL,
            raw_rpmdb_backend TEXT NOT NULL,
            raw_rpmdb_compression TEXT NOT NULL,
            raw_rpmdb_json TEXT NOT NULL,
            payload_json TEXT NOT NULL,
            created_at INTEGER NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_web_agent_snapshots_agent
            ON web_agent_snapshots(agent_id, scanned_at DESC, created_at DESC);

        CREATE TABLE IF NOT EXISTS web_node_batches (
            batch_id TEXT PRIMARY KEY,
            title TEXT NOT NULL DEFAULT '',
            scenario TEXT NOT NULL DEFAULT 'manual',
            rollout_mode TEXT NOT NULL DEFAULT 'parallel',
            actor TEXT NOT NULL,
            reason TEXT NOT NULL DEFAULT '',
            target_count INTEGER NOT NULL DEFAULT 0,
            created_at INTEGER NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_web_node_batches_created
            ON web_node_batches(created_at DESC);

        CREATE TABLE IF NOT EXISTS web_node_jobs (
            job_id TEXT PRIMARY KEY,
            batch_id TEXT NOT NULL DEFAULT '',
            agent_id TEXT NOT NULL,
            action_kind TEXT NOT NULL,
            status TEXT NOT NULL,
            actor TEXT NOT NULL,
            reason TEXT NOT NULL DEFAULT '',
            spec_json TEXT NOT NULL,
            signed_envelope_json TEXT NOT NULL,
            plan_sha256 TEXT NOT NULL,
            signature_hex TEXT NOT NULL,
            created_at INTEGER NOT NULL,
            updated_at INTEGER NOT NULL,
            started_at INTEGER,
            finished_at INTEGER,
            before_json TEXT NOT NULL DEFAULT '{}',
            after_json TEXT NOT NULL DEFAULT '{}',
            tx_id TEXT NOT NULL DEFAULT '',
            bytes_streamed INTEGER NOT NULL DEFAULT 0,
            cache_hits INTEGER NOT NULL DEFAULT 0,
            cache_misses INTEGER NOT NULL DEFAULT 0,
            error_reason TEXT NOT NULL DEFAULT ''
        );

        CREATE INDEX IF NOT EXISTS idx_web_node_jobs_agent_status
            ON web_node_jobs(agent_id, status, created_at ASC);

        CREATE INDEX IF NOT EXISTS idx_web_node_jobs_created
            ON web_node_jobs(created_at DESC);

        CREATE TABLE IF NOT EXISTS web_node_job_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            job_id TEXT NOT NULL,
            agent_id TEXT NOT NULL,
            phase TEXT NOT NULL,
            seq INTEGER NOT NULL,
            ts INTEGER NOT NULL,
            stream TEXT NOT NULL,
            message TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_web_node_job_logs_job
            ON web_node_job_logs(job_id, seq ASC, id ASC);

        CREATE TABLE IF NOT EXISTS web_vuln_exceptions (
            exception_id TEXT PRIMARY KEY,
            cve_id TEXT NOT NULL,
            advisory_id TEXT NOT NULL DEFAULT '',
            agent_id TEXT NOT NULL DEFAULT '',
            package_name TEXT NOT NULL DEFAULT '',
            decision TEXT NOT NULL,
            reason TEXT NOT NULL,
            approver TEXT NOT NULL,
            created_at INTEGER NOT NULL,
            expires_at INTEGER NOT NULL,
            revoked INTEGER NOT NULL DEFAULT 0
        );

        CREATE INDEX IF NOT EXISTS idx_web_vuln_exceptions_cve
            ON web_vuln_exceptions(cve_id, revoked, expires_at);

        CREATE TABLE IF NOT EXISTS web_agent_vuln_cache (
            agent_id TEXT PRIMARY KEY,
            snapshot_id TEXT NOT NULL,
            secdb_sha256 TEXT NOT NULL,
            intel_sig TEXT NOT NULL DEFAULT '',
            summary_json TEXT NOT NULL,
            analyzed_at INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS web_host_operator_meta (
            agent_id TEXT PRIMARY KEY,
            owners_json TEXT NOT NULL DEFAULT '[]',
            description TEXT NOT NULL DEFAULT '',
            tags_json TEXT NOT NULL DEFAULT '{}',
            host_group TEXT NOT NULL DEFAULT '',
            criticality TEXT NOT NULL DEFAULT '',
            maintenance_window TEXT NOT NULL DEFAULT '',
            location TEXT NOT NULL DEFAULT '',
            notes TEXT NOT NULL DEFAULT '',
            updated_by TEXT NOT NULL DEFAULT '',
            updated_at INTEGER NOT NULL DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS web_agent_hardware_facts (
            agent_id TEXT PRIMARY KEY,
            hardware_facts_json TEXT NOT NULL DEFAULT '{}',
            dnf_context_json TEXT NOT NULL DEFAULT '{}',
            hardware_summary_json TEXT NOT NULL DEFAULT '{}',
            collected_at INTEGER NOT NULL DEFAULT 0,
            updated_at INTEGER NOT NULL DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS web_agent_pinned_repos (
            agent_id TEXT PRIMARY KEY,
            repos_json TEXT NOT NULL DEFAULT '[]',
            updated_by TEXT NOT NULL DEFAULT '',
            updated_at INTEGER NOT NULL DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS web_agent_binary_status (
            agent_id TEXT PRIMARY KEY,
            scanner_version TEXT NOT NULL DEFAULT '',
            binary_sha256 TEXT NOT NULL DEFAULT '',
            reported_at INTEGER NOT NULL DEFAULT 0,
            last_auto_attempt_sha256 TEXT NOT NULL DEFAULT '',
            last_auto_attempt_at INTEGER NOT NULL DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS web_agent_update_policy (
            scope_key TEXT PRIMARY KEY,
            auto_update_enabled INTEGER NOT NULL DEFAULT 1,
            cooldown_secs INTEGER NOT NULL DEFAULT 300,
            updated_by TEXT NOT NULL DEFAULT 'system',
            updated_at INTEGER NOT NULL DEFAULT 0
        );

        INSERT OR IGNORE INTO web_agent_update_policy (
            scope_key, auto_update_enabled, cooldown_secs, updated_by, updated_at
        ) VALUES ('global', 1, 300, 'system', 0);

        CREATE TABLE IF NOT EXISTS web_patch_policies (
            scope_key TEXT PRIMARY KEY,
            auto_patch_enabled INTEGER NOT NULL DEFAULT 0,
            max_scan_freshness_secs INTEGER NOT NULL DEFAULT 86400,
            allow_service_restart_auto INTEGER NOT NULL DEFAULT 0,
            allow_reboot_auto INTEGER NOT NULL DEFAULT 0,
            allow_kernel_auto INTEGER NOT NULL DEFAULT 0,
            allow_removal_auto INTEGER NOT NULL DEFAULT 0,
            maintenance_window TEXT NOT NULL DEFAULT '',
            updated_by TEXT NOT NULL DEFAULT 'system',
            updated_at INTEGER NOT NULL DEFAULT 0
        );

        INSERT OR IGNORE INTO web_patch_policies (
            scope_key, auto_patch_enabled, max_scan_freshness_secs,
            allow_service_restart_auto, allow_reboot_auto, allow_kernel_auto,
            allow_removal_auto, maintenance_window, updated_by, updated_at
        ) VALUES ('global', 0, 86400, 0, 0, 0, 0, '', 'system', 0);

        CREATE TABLE IF NOT EXISTS web_patch_proposals (
            proposal_id TEXT PRIMARY KEY,
            agent_id TEXT NOT NULL,
            snapshot_id TEXT NOT NULL,
            mirror_signature TEXT NOT NULL DEFAULT '',
            status TEXT NOT NULL,
            risk_tier TEXT NOT NULL,
            risk_reasons_json TEXT NOT NULL DEFAULT '[]',
            packages_json TEXT NOT NULL DEFAULT '[]',
            resolved_nevras_json TEXT NOT NULL DEFAULT '[]',
            repos_json TEXT NOT NULL DEFAULT '[]',
            affected_services_json TEXT NOT NULL DEFAULT '[]',
            reboot_required INTEGER NOT NULL DEFAULT 0,
            gpu_compat_status TEXT NOT NULL DEFAULT 'not_applicable',
            gpu_compat_detail TEXT NOT NULL DEFAULT '',
            scan_age_secs INTEGER NOT NULL DEFAULT 0,
            estimated_bytes INTEGER NOT NULL DEFAULT 0,
            cve_ids_json TEXT NOT NULL DEFAULT '[]',
            dispatched_job_id TEXT NOT NULL DEFAULT '',
            approved_by TEXT NOT NULL DEFAULT '',
            approved_at INTEGER,
            rejected_by TEXT NOT NULL DEFAULT '',
            rejection_reason TEXT NOT NULL DEFAULT '',
            created_at INTEGER NOT NULL,
            updated_at INTEGER NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_web_patch_proposals_agent_status
            ON web_patch_proposals(agent_id, status, created_at DESC);

        CREATE INDEX IF NOT EXISTS idx_web_patch_proposals_status
            ON web_patch_proposals(status, risk_tier, created_at DESC);",
    )
    .map_err(|e| format!("init control-web schema: {e}"))?;

    ensure_column(
        conn,
        "web_enrollment_tokens",
        "default_owner",
        "TEXT NOT NULL DEFAULT ''",
    )?;
    ensure_column(
        conn,
        "web_enrollment_tokens",
        "default_tags_json",
        "TEXT NOT NULL DEFAULT '[]'",
    )?;
    ensure_column(conn, "web_agents", "kernel", "TEXT NOT NULL DEFAULT ''")?;
    ensure_column(conn, "web_agents", "owner", "TEXT NOT NULL DEFAULT ''")?;
    ensure_column(
        conn,
        "web_agents",
        "service_mode",
        "TEXT NOT NULL DEFAULT 'unknown'",
    )?;
    ensure_column(conn, "web_agents", "last_scan_at", "INTEGER")?;
    ensure_column(
        conn,
        "web_patch_proposals",
        "resolved_nevras_json",
        "TEXT NOT NULL DEFAULT '[]'",
    )?;
    ensure_column(
        conn,
        "web_patch_proposals",
        "rejected_by",
        "TEXT NOT NULL DEFAULT ''",
    )?;
    ensure_column(
        conn,
        "web_patch_proposals",
        "rejection_reason",
        "TEXT NOT NULL DEFAULT ''",
    )?;
    ensure_column(
        conn,
        "web_node_jobs",
        "batch_id",
        "TEXT NOT NULL DEFAULT ''",
    )?;
    conn.execute_batch(
        "CREATE INDEX IF NOT EXISTS idx_web_node_jobs_batch ON web_node_jobs(batch_id, created_at DESC);",
    )
    .map_err(|e| format!("create idx_web_node_jobs_batch: {e}"))?;
    Ok(())
}

fn ensure_column(conn: &Connection, table: &str, col: &str, decl: &str) -> Result<(), String> {
    let mut stmt = conn
        .prepare(&format!("PRAGMA table_info({table})"))
        .map_err(|e| format!("pragma table_info({table}): {e}"))?;
    let cols = stmt
        .query_map([], |row| row.get::<_, String>(1))
        .map_err(|e| format!("read columns of {table}: {e}"))?
        .collect::<rusqlite::Result<Vec<_>>>()
        .map_err(|e| format!("collect columns of {table}: {e}"))?;
    if !cols.iter().any(|c| c == col) {
        conn.execute(&format!("ALTER TABLE {table} ADD COLUMN {col} {decl}"), [])
            .map_err(|e| format!("alter {table} add {col}: {e}"))?;
    }
    Ok(())
}

/// Opens all control-plane stores backed by one shared SQLite database.
pub struct ControlWebBundle {
    pub admins: AdminStore,
    pub auth: AuthStore,
    pub snapshots: AgentSnapshotStore,
    pub node_ops: NodeOpsStore,
    pub vuln_review: VulnReviewStore,
    pub host_meta: HostMetaStore,
    pub patch_policy: PatchPolicyStore,
}

impl ControlWebBundle {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, String> {
        let db = open_control_web_connection(path)?;
        let admins = AdminStore::open_with_connection(Arc::clone(&db))?;
        let auth = AuthStore::open_with_connection(Arc::clone(&db))?;
        let snapshots = AgentSnapshotStore::open_with_connection(Arc::clone(&db))?;
        let node_ops = NodeOpsStore::open_with_connection(Arc::clone(&db))?;
        let vuln_review = VulnReviewStore::open_with_connection(Arc::clone(&db))?;
        let host_meta = HostMetaStore::open_with_connection(Arc::clone(&db))?;
        let patch_policy = PatchPolicyStore::open_with_connection(db)?;
        Ok(Self {
            admins,
            auth,
            snapshots,
            node_ops,
            vuln_review,
            host_meta,
            patch_policy,
        })
    }
}

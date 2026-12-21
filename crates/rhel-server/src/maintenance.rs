//! Credentials for server maintenance are provisioned by the deployment.
//! Neither an HTTP identity hint nor a key issued by the legacy web UI grants these roles.
use rhel_control::admins::AdminStore;
use rhel_core::sha256::sha256_hex;

#[derive(Clone, Copy, PartialEq)]
pub(super) enum Role {
    Reload,
    SuperAdmin,
}

pub(super) struct Credentials {
    reload: Option<String>,
    super_admin: Option<String>,
    super_admin_user: String,
}

impl Credentials {
    pub(super) fn new(reload: &str, super_admin: &str, username: &str) -> Self {
        fn digest(token: &str) -> Option<String> {
            let token = token.trim();
            (!token.is_empty()).then(|| sha256_hex(token.as_bytes()))
        }
        let mut reload = digest(reload);
        let mut super_admin = digest(super_admin);
        if reload.is_some() && reload == super_admin {
            eprintln!("WARNING: maintenance roles share a token; both roles disabled");
            reload = None;
            super_admin = None;
        } else {
            if reload.is_none() {
                eprintln!("WARNING: reload token missing; repository maintenance disabled");
            }
            if super_admin.is_none() || username.trim().is_empty() {
                eprintln!("WARNING: release administrator credentials incomplete");
                super_admin = None;
            }
        }
        Self {
            reload,
            super_admin,
            super_admin_user: username.trim().to_owned(),
        }
    }

    pub(super) fn active_super_admin_user(&self) -> Option<&str> {
        self.super_admin
            .is_some()
            .then_some(self.super_admin_user.as_str())
    }

    pub(super) fn authenticate(&self, token: &str, admins: &AdminStore) -> Option<(Role, String)> {
        let supplied = sha256_hex(token.as_bytes());
        let matches = |digest: &String| {
            // Both inputs are fixed-width SHA-256 hex. Visit all bytes and
            // prevent replacement with an early-exiting memcmp.
            digest
                .bytes()
                .zip(supplied.bytes())
                .fold(0u8, |diff, (a, b)| diff | std::hint::black_box(a ^ b))
                == 0
        };
        if self.reload.as_ref().is_some_and(matches) {
            Some((Role::Reload, "service:reload".into()))
        } else if self.super_admin.as_ref().is_some_and(matches) {
            let user = admins.find_active_admin(&self.super_admin_user)?;
            (user.role == "super_admin")
                .then(|| (Role::SuperAdmin, format!("admin:{}", user.username)))
        } else {
            None
        }
    }
}

pub(super) fn policy(method: &str, path: &str) -> Option<(Role, &'static str)> {
    let action = match (method, path) {
        ("GET", "/api/v1/secdb/export") => "secdb.export",
        ("POST", "/api/v1/secdb/import") => "secdb.import",
        ("POST", "/api/v1/secdb/refresh") => "secdb.refresh",
        ("POST", "/api/v1/secdb/switch") => "secdb.switch",
        ("POST", "/api/v1/secdb/reload") => "secdb.reload",
        ("POST", "/api/v1/secdb/upload") => "secdb.upload",
        ("POST", "/api/v1/secdb/jobs") => "secdb.job.create",
        ("GET", "/api/v1/secdb/jobs" | "/api/v1/secdb/import-status") => "secdb.job.read",
        ("DELETE", p) if p.starts_with("/api/v1/secdb/jobs/") => "secdb.job.delete",
        ("POST", p) if p.starts_with("/api/v1/secdb/jobs/") && p.ends_with("/cancel") => {
            "secdb.job.cancel"
        }
        ("POST", p) if p.starts_with("/api/v1/secdb/jobs/") => "secdb.job.publish",
        ("GET", p) if p.starts_with("/api/v1/secdb/jobs/") => "secdb.job.read",
        ("POST", "/api/v1/repos/reload") => "repos.reload",
        ("POST", "/api/v1/repocache/sync") => "repocache.sync",
        ("POST", "/api/v1/repocache/config") => "repocache.config.save",
        ("POST", "/api/v1/repocache/probe") => "repocache.probe",
        ("POST", "/api/v1/repocache/mirror/discover") => "repocache.mirror.discover",
        ("POST", "/api/v1/repocache/mirror/import") => "repocache.mirror.import",
        ("GET", "/api/v1/repocache/modules") => "repocache.modules.read",
        ("GET", "/api/v1/repocache/advisories") => "repocache.advisories.read",
        ("GET", "/api/v1/repocache/profile") => "repocache.profile.read",
        ("POST" | "DELETE", p) if p.starts_with("/api/v1/repocache/sources/") => "repocache.source",
        ("POST", "/api/v1/admins") => return Some((Role::SuperAdmin, "admin.create")),
        ("POST", p) if p.starts_with("/api/v1/admins/") => {
            return Some((Role::SuperAdmin, "admin.manage"))
        }
        ("POST", "/api/v1/system/update/config") => {
            return Some((Role::SuperAdmin, "system.update.config"))
        }
        ("POST", "/api/v1/system/update/check") => {
            return Some((Role::SuperAdmin, "system.update.check"))
        }
        ("POST", "/api/v1/system/update/apply") => {
            return Some((Role::SuperAdmin, "system.update.apply"))
        }
        ("POST", "/api/v1/system/update/rollback") => {
            return Some((Role::SuperAdmin, "system.update.rollback"))
        }
        ("GET", "/api/v1/system/status" | "/api/v1/system/update/config") => {
            return Some((Role::SuperAdmin, "system.read"))
        }
        ("GET", "/api/v1/admins") => return Some((Role::SuperAdmin, "admin.list")),
        // These are the public, read-only operations in maintenance namespaces.
        (
            "GET",
            "/api/v1/repos"
            | "/api/v1/secdb/catalog"
            | "/api/v1/secdb/blast-radius"
            | "/api/v1/repocache/packages"
            | "/api/v1/repocache/package-detail"
            | "/api/v1/repocache/file-owners"
            | "/api/v1/repocache/sources",
        )
        | (
            "POST",
            "/api/v1/repos/resolve-deps" | "/api/v1/repocache/plan" | "/api/v1/repocache/analyze",
        ) => return None,
        ("GET", "/api/v1/repocache/config") => "repocache.config.read",
        ("GET", "/install.sh") => return None,
        ("GET", p) if p.starts_with("/downloads/") => return None,
        ("POST", "/api/v1/agents/enroll") => return None, // one-time enrollment credential in body
        ("GET", "/api/v1/node-ops/pubkey" | "/api/v1/trust/root-pubkey") => return None,
        ("GET", p) if p.starts_with("/api/v1/trust/") => {
            return Some((Role::SuperAdmin, "trust.read"))
        }
        ("POST", p) if p.starts_with("/api/v1/trust/") => {
            return Some((Role::SuperAdmin, "trust.write"))
        }
        ("GET", p) if p.starts_with("/api/v1/mirror-ops/") => {
            return Some((Role::SuperAdmin, "mirror_ops.read"))
        }
        ("POST" | "DELETE", p) if p.starts_with("/api/v1/mirror-ops/") => {
            return Some((Role::SuperAdmin, "mirror_ops.write"))
        }
        ("GET", p) if p.starts_with("/api/v1/node-ops/agents/") && p.ends_with("/next") => {
            return None; // agent bearer auth checked in handler
        }
        ("POST", p) if p.starts_with("/api/v1/node-ops/agents/") && p.ends_with("/status") => {
            return None; // agent bearer auth checked in handler
        }
        ("POST", "/api/v1/stream/batch") => return None, // agent or admin auth checked in handler
        ("GET", p) if p.starts_with("/api/v1/blobs/sha256/") => return None, // agent or admin auth
        ("GET", "/api/v1/node-ops/cache/stats" | "/api/v1/node-ops/jobs") => {
            return Some((Role::SuperAdmin, "node_ops.read"))
        }
        ("GET", p) if p.starts_with("/api/v1/node-ops/") => {
            return Some((Role::SuperAdmin, "node_ops.read"))
        }
        ("POST", p) if p.starts_with("/api/v1/node-ops/") => {
            return Some((Role::SuperAdmin, "node_ops.write"))
        }
        ("GET", "/api/v1/vulns/fleet" | "/api/v1/vulns/exceptions") => {
            return Some((Role::SuperAdmin, "vulns.read"))
        }
        ("POST", "/api/v1/vulns/exceptions" | "/api/v1/vulns/remediate") => {
            return Some((Role::SuperAdmin, "vulns.write"))
        }
        ("DELETE", p) if p.starts_with("/api/v1/vulns/exceptions/") => {
            return Some((Role::SuperAdmin, "vulns.write"))
        }
        ("GET", "/api/v1/planner/policies" | "/api/v1/planner/proposals") => {
            return Some((Role::SuperAdmin, "planner.read"))
        }
        ("PUT", p) if p.starts_with("/api/v1/planner/policies/") => {
            return Some((Role::SuperAdmin, "planner.policy.write"))
        }
        ("POST", "/api/v1/planner/evaluate") => {
            return Some((Role::SuperAdmin, "planner.evaluate"))
        }
        ("POST", p) if p.starts_with("/api/v1/planner/proposals/") => {
            return Some((Role::SuperAdmin, "planner.proposal.decide"))
        }
        (_, p) => match p.strip_prefix("/api/v1/")?.split('/').next()? {
            "scans" | "audit" | "hosts" | "tokens" | "agents" | "jobs" | "campaigns" | "vulns"
            | "planner" => return Some((Role::SuperAdmin, "host.manage")),
            "node-ops" | "stream" | "blobs" => return Some((Role::SuperAdmin, "node_ops.manage")),
            "admins" | "system" => return Some((Role::SuperAdmin, "system.manage")),
            "secdb" | "repos" | "repocache" => "repository.manage",
            _ => return None,
        },
    };
    Some((Role::Reload, action))
}

/// The adapter must establish publisher trust, signed manifest freshness, and the
/// binding of its Sec-DB entry to these exact bytes and advance the durable cursor.
pub(super) trait SecDbVerifier: Send + Sync {
    fn verify(
        &self,
        artifact: &[u8],
        signed_manifest: &str,
        previous: &rhel_crypto::BundleHistory,
    ) -> Result<rhel_crypto::BundleHistory, SignatureError>;
}

/// Only these operator-facing reasons may reach the audit log.
#[derive(Debug)]
pub(super) enum SignatureError {
    Expired,
    UnknownKey,
    Malformed,
    Invalid,
}
impl SignatureError {
    pub(super) fn description(&self) -> &'static str {
        match self {
            Self::Expired => "signed manifest expired",
            Self::UnknownKey => "unknown signing key",
            Self::Malformed => "malformed signed manifest",
            Self::Invalid => "invalid artifact signature",
        }
    }
}

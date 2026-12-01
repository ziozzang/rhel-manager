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
            }
        }
        Self {
            reload,
            super_admin,
            super_admin_user: username.trim().to_owned(),
        }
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
        ("POST", "/api/v1/secdb/reload") => "secdb.reload",
        ("POST", "/api/v1/secdb/upload") => "secdb.upload",
        ("POST", "/api/v1/repos/reload") => "repos.reload",
        ("POST", "/api/v1/repocache/sync") => "repocache.sync",
        ("POST", "/api/v1/repocache/config") => "repocache.config.save",
        ("POST", "/api/v1/repocache/probe") => "repocache.probe",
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
        _ => return None,
    };
    Some((Role::Reload, action))
}

/// The adapter must establish publisher trust, signed manifest freshness, and the
/// binding of its Sec-DB entry to these exact bytes. No production adapter is
/// installed until the offline import and key-management crates are integrated.
pub(super) trait SecDbVerifier: Send + Sync {
    fn verify(&self, artifact: &[u8], signed_manifest: &str) -> Result<(), String>;
}

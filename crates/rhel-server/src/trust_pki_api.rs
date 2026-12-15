//! HTTP API handlers for `/api/v1/trust/*` (Root -> Signing Key chain,
//! Root-signed GPG keyring pinning, and internal corporate RPM signing).

use std::net::TcpStream;
use std::path::PathBuf;

use rhel_core::storage_path::StorageName;
use serde::Deserialize;
use serde_json::json;

use crate::{send_error, send_response, AppState};

#[derive(Deserialize)]
struct RotateSigningKeyReq {
    #[serde(default)]
    label: String,
    #[serde(default = "default_valid_days")]
    valid_days: u64,
}

fn default_valid_days() -> u64 {
    180
}

#[derive(Deserialize)]
struct SyncMirrorGpgReq {
    #[serde(default = "default_true")]
    auto_approve: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Deserialize)]
struct ImportGpgKeyReq {
    repo_id: String,
    pem: String,
    #[serde(default = "default_true")]
    approve: bool,
}

#[derive(Deserialize)]
struct KeyStatusReq {
    #[serde(default)]
    repo_id: String,
}

#[derive(Deserialize)]
struct InitInternalGpgReq {
    #[serde(default)]
    name: String,
    #[serde(default)]
    email: String,
    #[serde(default = "default_gpg_expire_days")]
    expire_days: u32,
}

fn default_gpg_expire_days() -> u32 {
    1095
}

#[derive(Deserialize)]
struct SignLocalRepoReq {
    repo_id: String,
}

fn send_serde_json<T: serde::Serialize>(stream: &mut TcpStream, status: u16, value: &T) {
    let bytes = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
    send_response(
        stream,
        status,
        "application/json; charset=utf-8",
        &bytes,
        None,
    );
}

pub(super) fn handle_trust_route(
    stream: &mut TcpStream,
    method: &str,
    path: &str,
    body: &[u8],
    admin_actor: &str,
    state: &AppState,
) {
    let trimmed = path.trim_start_matches("/api/v1/trust/").trim_matches('/');
    let parts: Vec<&str> = if trimmed.is_empty() {
        Vec::new()
    } else {
        trimmed.split('/').collect()
    };

    match (method, parts.as_slice()) {
        ("GET", ["root-pubkey"]) => {
            send_serde_json(
                stream,
                200,
                &json!({
                    "algorithm": "ed25519",
                    "root_pubkey_hex": state.trust_pki.root_pubkey_hex(),
                    "active_signing_key_id": state.trust_pki.active_signing_key_id(),
                    "active_signing_pubkey_hex": state.trust_pki.active_signing_pubkey_hex(),
                    "trust_policy": state.trust_pki.signed_trust_policy(),
                }),
            );
        }
        ("GET", ["summary"]) => {
            let policy = state.trust_pki.trust_policy_doc();
            let signed_policy = state.trust_pki.signed_trust_policy();
            let (keyring_doc, signed_keyring, keyring_sig_ok) =
                state.trust_pki.gpg_keyring_snapshot();
            let internal_gpg = state.trust_pki.internal_gpg_meta();
            let approved_count = keyring_doc
                .keys
                .iter()
                .filter(|k| k.status == "approved")
                .count();
            let revoked_count = keyring_doc
                .keys
                .iter()
                .filter(|k| k.status == "revoked")
                .count();
            let pending_count = keyring_doc
                .keys
                .iter()
                .filter(|k| k.status == "pending")
                .count();

            // Summarize keys without sending giant PEM blocks for every row in list view.
            let keys_summary: Vec<serde_json::Value> = keyring_doc
                .keys
                .iter()
                .map(|k| {
                    json!({
                        "repo_id": k.repo_id,
                        "fingerprint": k.fingerprint,
                        "key_id": k.key_id,
                        "uid": k.uid,
                        "algorithm": k.algorithm,
                        "created_at": k.created_at,
                        "expires_at": k.expires_at,
                        "pem_sha256": k.pem_sha256,
                        "status": k.status,
                        "source": k.source,
                        "approved_by": k.approved_by,
                        "approved_at": k.approved_at,
                    })
                })
                .collect();

            send_serde_json(
                stream,
                200,
                &json!({
                    "root_pubkey_hex": state.trust_pki.root_pubkey_hex(),
                    "policy": policy,
                    "policy_sha256": signed_policy.policy_sha256,
                    "gpg_keyring": {
                        "generation": keyring_doc.generation,
                        "updated_at": keyring_doc.updated_at,
                        "keyring_sha256": signed_keyring.keyring_sha256,
                        "root_signature_valid": keyring_sig_ok,
                        "total_keys": keyring_doc.keys.len(),
                        "approved_keys": approved_count,
                        "pending_keys": pending_count,
                        "revoked_keys": revoked_count,
                        "keys": keys_summary,
                    },
                    "internal_gpg": internal_gpg,
                }),
            );
        }
        ("POST", ["signing-keys", "rotate"]) => {
            let req: RotateSigningKeyReq = if body.is_empty() {
                RotateSigningKeyReq {
                    label: String::new(),
                    valid_days: default_valid_days(),
                }
            } else {
                match serde_json::from_slice(body) {
                    Ok(r) => r,
                    Err(e) => {
                        send_error(stream, 400, &format!("invalid rotate request json: {e}"));
                        return;
                    }
                }
            };
            match state
                .trust_pki
                .rotate_signing_key(&req.label, req.valid_days)
            {
                Ok((new_key, policy)) => {
                    state.audit.record(
                        admin_actor,
                        "trust.signing_key.rotate",
                        &new_key.key_id,
                        "ok",
                        &format!("generation={} label={}", policy.generation, new_key.label),
                    );
                    send_serde_json(
                        stream,
                        201,
                        &json!({
                            "new_key": new_key,
                            "policy": policy,
                        }),
                    );
                }
                Err(e) => send_error(stream, 500, &e),
            }
        }
        ("POST", ["signing-keys", key_id, "revoke"]) => {
            if StorageName::new(key_id).is_err() {
                send_error(stream, 400, "invalid key_id");
                return;
            }
            match state.trust_pki.revoke_signing_key(key_id) {
                Ok(policy) => {
                    state.audit.record(
                        admin_actor,
                        "trust.signing_key.revoke",
                        key_id,
                        "ok",
                        &format!(
                            "generation={} active_key_id={}",
                            policy.generation, policy.active_key_id
                        ),
                    );
                    send_serde_json(stream, 200, &json!({ "policy": policy }));
                }
                Err(e) => send_error(stream, 400, &e),
            }
        }
        ("POST", ["gpg-keys", "sync-mirror"]) => {
            let req: SyncMirrorGpgReq = if body.is_empty() {
                SyncMirrorGpgReq { auto_approve: true }
            } else {
                serde_json::from_slice(body).unwrap_or(SyncMirrorGpgReq { auto_approve: true })
            };
            match state.trust_pki.sync_mirror_gpg_keys(
                state.stream_gateway.mirror_root(),
                admin_actor,
                req.auto_approve,
            ) {
                Ok(report) => {
                    state.audit.record(
                        admin_actor,
                        "trust.gpg_keys.sync_mirror",
                        &state.stream_gateway.mirror_root().display().to_string(),
                        if report.tamper_warnings.is_empty() {
                            "ok"
                        } else {
                            "warning"
                        },
                        &format!(
                            "scanned={} added={} unchanged={} warnings={}",
                            report.scanned,
                            report.added,
                            report.unchanged,
                            report.tamper_warnings.len()
                        ),
                    );
                    send_serde_json(stream, 200, &report);
                }
                Err(e) => send_error(stream, 500, &e),
            }
        }
        ("POST", ["gpg-keys", "import"]) => {
            let req: ImportGpgKeyReq = match serde_json::from_slice(body) {
                Ok(r) => r,
                Err(e) => {
                    send_error(stream, 400, &format!("invalid gpg import json: {e}"));
                    return;
                }
            };
            match state.trust_pki.import_custom_gpg_key(
                &req.repo_id,
                &req.pem,
                admin_actor,
                req.approve,
                "custom",
            ) {
                Ok(entry) => {
                    state.audit.record(
                        admin_actor,
                        "trust.gpg_key.import",
                        &entry.repo_id,
                        "ok",
                        &format!(
                            "fingerprint={} status={} uid={}",
                            entry.fingerprint, entry.status, entry.uid
                        ),
                    );
                    send_serde_json(stream, 201, &json!({ "key": entry }));
                }
                Err(e) => send_error(stream, 400, &e),
            }
        }
        ("POST", ["gpg-keys", fingerprint, action]) if matches!(*action, "approve" | "revoke") => {
            let req: KeyStatusReq = if body.is_empty() {
                KeyStatusReq {
                    repo_id: String::new(),
                }
            } else {
                serde_json::from_slice(body).unwrap_or(KeyStatusReq {
                    repo_id: String::new(),
                })
            };
            let new_status = if *action == "approve" {
                "approved"
            } else {
                "revoked"
            };
            match state.trust_pki.set_gpg_key_status(
                &req.repo_id,
                fingerprint,
                new_status,
                admin_actor,
            ) {
                Ok(entry) => {
                    state.audit.record(
                        admin_actor,
                        &format!("trust.gpg_key.{action}"),
                        &entry.fingerprint,
                        "ok",
                        &format!("repo_id={} status={}", entry.repo_id, entry.status),
                    );
                    send_serde_json(stream, 200, &json!({ "key": entry }));
                }
                Err(e) => send_error(stream, 400, &e),
            }
        }
        ("POST", ["internal-gpg", "init"]) => {
            let req: InitInternalGpgReq = if body.is_empty() {
                InitInternalGpgReq {
                    name: String::new(),
                    email: String::new(),
                    expire_days: default_gpg_expire_days(),
                }
            } else {
                match serde_json::from_slice(body) {
                    Ok(r) => r,
                    Err(e) => {
                        send_error(stream, 400, &format!("invalid internal gpg init json: {e}"));
                        return;
                    }
                }
            };
            match state.trust_pki.init_internal_gpg_key(
                &req.name,
                &req.email,
                req.expire_days,
                admin_actor,
            ) {
                Ok(meta) => {
                    state.audit.record(
                        admin_actor,
                        "trust.internal_gpg.init",
                        &meta.fingerprint,
                        "ok",
                        &format!("uid={} algo={}", meta.uid, meta.algorithm),
                    );
                    send_serde_json(stream, 201, &json!({ "internal_gpg": meta }));
                }
                Err(e) => send_error(stream, 500, &e),
            }
        }
        ("GET", ["internal-gpg", "pubkey"]) => match state.trust_pki.internal_gpg_meta() {
            Some(meta) => send_response(
                stream,
                200,
                "application/pgp-keys; charset=utf-8",
                meta.public_key_pem.as_bytes(),
                Some("Content-Disposition: attachment; filename=\"RPM-GPG-KEY-rhel-manager-internal.asc\"\r\n"),
            ),
            None => send_error(stream, 404, "internal GPG signing key not initialized"),
        },
        ("POST", ["internal-gpg", "sign-rpm"]) => {
            if body.is_empty() {
                send_error(stream, 400, "empty RPM upload body");
                return;
            }
            match state.trust_pki.sign_rpm_bytes(body) {
                Ok((signed_bytes, report)) => {
                    state.audit.record(
                        admin_actor,
                        "trust.internal_gpg.sign_rpm",
                        &report.fingerprint,
                        "ok",
                        &format!(
                            "orig_bytes={} signed_bytes={} sha256={}",
                            report.original_size,
                            report.signed_size,
                            &report.signed_sha256[..16]
                        ),
                    );
                    let extra = format!(
                        "X-RPM-GPG-Fingerprint: {}\r\nX-RPM-GPG-Key-ID: {}\r\nX-RPM-SHA256: {}\r\nContent-Disposition: attachment; filename=\"signed.rpm\"\r\n",
                        report.fingerprint, report.key_id, report.signed_sha256
                    );
                    send_response(
                        stream,
                        200,
                        "application/x-rpm",
                        &signed_bytes,
                        Some(&extra),
                    );
                }
                Err(e) => send_error(stream, 400, &e),
            }
        }
        ("POST", ["internal-gpg", "sign-repo"]) => {
            let req: SignLocalRepoReq = match serde_json::from_slice(body) {
                Ok(r) => r,
                Err(e) => {
                    send_error(stream, 400, &format!("invalid sign-repo json: {e}"));
                    return;
                }
            };
            let rid = req.repo_id.trim();
            if StorageName::new(rid).is_err() {
                send_error(stream, 400, "invalid repo_id");
                return;
            }
            let local_dir: Option<PathBuf> = {
                let cfg = state.repo_config.read().unwrap();
                cfg.repositories
                    .iter()
                    .find(|r| r.repo_id == rid)
                    .and_then(|r| {
                        let resolved = cfg.resolve_url(&r.source_url);
                        let trimmed = resolved.trim();
                        if trimmed.starts_with("file://") || trimmed.starts_with('/') {
                            let p = trimmed.strip_prefix("file://").unwrap_or(trimmed);
                            Some(PathBuf::from(p))
                        } else {
                            None
                        }
                    })
            };
            let Some(dir) = local_dir else {
                send_error(
                    stream,
                    400,
                    "repo_id must be a configured local file repository",
                );
                return;
            };
            match state.trust_pki.sign_local_repo_dir(&dir) {
                Ok((count, files)) => {
                    state.audit.record(
                        admin_actor,
                        "trust.internal_gpg.sign_repo",
                        rid,
                        "ok",
                        &format!("signed_rpms={count} dir={}", dir.display()),
                    );
                    send_serde_json(
                        stream,
                        200,
                        &json!({
                            "repo_id": rid,
                            "signed_count": count,
                            "files": files,
                        }),
                    );
                }
                Err(e) => send_error(stream, 400, &e),
            }
        }
        _ => send_error(stream, 404, "unknown trust endpoint"),
    }
}

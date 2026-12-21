//! Integrated Root -> Signing Key trust chain (with rotation & revocation),
//! Root-signed GPG keyring pinning (fail-closed against tampering/unapproved keys),
//! and internal corporate GPG RPM v4 signing.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::RwLock;

use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use rhel_core::sha256::sha256_hex;
use rhel_core::storage_path::StorageName;
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519};
use serde::{Deserialize, Serialize};
use tempfile::NamedTempFile;
use zeroize::Zeroizing;

use crate::stream_delivery::{ActionPlan, SignedActionEnvelope};
use crate::unix_now;

const DEFAULT_DELEGATION_DAYS: u64 = 180;
const POLICY_VALIDITY_SECS: u64 = 90 * 86_400;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DelegatedSigningKey {
    pub key_id: String,
    pub pubkey_hex: String,
    pub label: String,
    pub not_before: u64,
    pub not_after: u64,
    pub revoked: bool,
    #[serde(default)]
    pub revoked_at: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrustPolicyDoc {
    pub schema_version: u32,
    pub generation: u64,
    pub issued_at: u64,
    pub expires_at: u64,
    pub active_key_id: String,
    pub delegated_keys: Vec<DelegatedSigningKey>,
    pub revoked_key_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedTrustPolicy {
    pub policy_json: String,
    pub policy_sha256: String,
    pub root_pubkey_hex: String,
    pub root_signature_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GpgKeyEntry {
    pub repo_id: String,
    pub fingerprint: String,
    pub key_id: String,
    pub uid: String,
    pub algorithm: String,
    pub created_at: Option<u64>,
    pub expires_at: Option<u64>,
    pub pem_sha256: String,
    pub pem: String,
    /// "approved" | "pending" | "revoked"
    pub status: String,
    /// "nas_mirror" | "custom" | "internal_signing"
    pub source: String,
    pub approved_by: String,
    pub approved_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GpgKeyringDoc {
    pub schema_version: u32,
    pub generation: u64,
    pub updated_at: u64,
    pub keys: Vec<GpgKeyEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedGpgKeyring {
    pub keyring_json: String,
    pub keyring_sha256: String,
    pub root_pubkey_hex: String,
    pub root_signature_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParsedGpgKeyInfo {
    pub fingerprint: String,
    pub key_id: String,
    pub uid: String,
    pub algorithm: String,
    pub created_at: Option<u64>,
    pub expires_at: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InternalGpgMeta {
    pub fingerprint: String,
    pub key_id: String,
    pub uid: String,
    pub algorithm: String,
    pub created_at: Option<u64>,
    pub expires_at: Option<u64>,
    pub public_key_pem: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MirrorGpgSyncReport {
    pub scanned: usize,
    pub added: usize,
    pub unchanged: usize,
    pub tamper_warnings: Vec<String>,
    pub generation: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedRpmReport {
    pub fingerprint: String,
    pub key_id: String,
    pub original_size: usize,
    pub signed_size: usize,
    pub signed_sha256: String,
    pub header_sha256: String,
}

struct ChainInner {
    policy: TrustPolicyDoc,
    signed_policy: SignedTrustPolicy,
    active_keypair: Ed25519KeyPair,
}

struct KeyringInner {
    doc: GpgKeyringDoc,
    signed: SignedGpgKeyring,
}

pub struct TrustPki {
    pki_dir: PathBuf,
    signing_keys_dir: PathBuf,
    internal_gpg_dir: PathBuf,
    root_keypair: Ed25519KeyPair,
    root_pubkey_hex: String,
    chain: RwLock<ChainInner>,
    keyring: RwLock<KeyringInner>,
    internal_gpg: RwLock<Option<InternalGpgMeta>>,
}

fn ensure_private_dir(path: &Path) -> Result<(), String> {
    fs::create_dir_all(path).map_err(|e| format!("create dir {}: {e}", path.display()))?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("chmod 0700 {}: {e}", path.display()))?;
    Ok(())
}

fn write_atomic(path: &Path, bytes: &[u8], mode: u32) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| format!("path {} has no parent", path.display()))?;
    fs::create_dir_all(parent).map_err(|e| format!("create parent {}: {e}", parent.display()))?;
    let mut tmp = NamedTempFile::new_in(parent)
        .map_err(|e| format!("create temp file in {}: {e}", parent.display()))?;
    tmp.write_all(bytes)
        .map_err(|e| format!("write temp {}: {e}", path.display()))?;
    tmp.as_file()
        .set_permissions(fs::Permissions::from_mode(mode))
        .map_err(|e| format!("chmod {:o} {}: {e}", mode, path.display()))?;
    tmp.as_file()
        .sync_all()
        .map_err(|e| format!("sync {}: {e}", path.display()))?;
    tmp.persist(path)
        .map_err(|e| format!("persist {}: {}", path.display(), e.error))?;
    Ok(())
}

fn write_private_key_file(path: &Path, pkcs8: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        ensure_private_dir(parent)?;
    }
    let tmp_path = path.with_extension("key.tmp");
    let _ = fs::remove_file(&tmp_path);
    let mut f = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&tmp_path)
        .map_err(|e| format!("create key {}: {e}", tmp_path.display()))?;
    f.write_all(pkcs8)
        .map_err(|e| format!("write key {}: {e}", tmp_path.display()))?;
    f.sync_all()
        .map_err(|e| format!("sync key {}: {e}", tmp_path.display()))?;
    drop(f);
    fs::rename(&tmp_path, path).map_err(|e| format!("rename key {}: {e}", path.display()))?;
    Ok(())
}

fn load_ed25519_key(path: &Path) -> Result<(Ed25519KeyPair, String), String> {
    let meta = fs::symlink_metadata(path).map_err(|e| format!("stat {}: {e}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(format!(
            "signing key {} must be a regular non-symlink file",
            path.display()
        ));
    }
    if meta.permissions().mode() & 0o077 != 0 {
        return Err(format!(
            "signing key {} permissions {:o} are too permissive",
            path.display(),
            meta.permissions().mode() & 0o777
        ));
    }
    let raw = Zeroizing::new(fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?);
    let kp = Ed25519KeyPair::from_pkcs8(&raw)
        .map_err(|_| format!("invalid Ed25519 PKCS#8 key {}", path.display()))?;
    let pub_hex = hex::encode(kp.public_key().as_ref());
    Ok((kp, pub_hex))
}

fn generate_ed25519_pkcs8() -> Result<Zeroizing<Vec<u8>>, String> {
    let rng = SystemRandom::new();
    let doc = Ed25519KeyPair::generate_pkcs8(&rng)
        .map_err(|_| "failed to generate Ed25519 keypair".to_string())?;
    Ok(Zeroizing::new(doc.as_ref().to_vec()))
}

pub fn key_id_from_pubkey_hex(pubkey_hex: &str) -> String {
    let digest = sha256_hex(pubkey_hex.trim().to_ascii_lowercase().as_bytes());
    digest.chars().take(16).collect()
}

pub fn verify_root_signature(
    root_pubkey_hex: &str,
    payload: &[u8],
    sig_hex: &str,
) -> Result<(), String> {
    let pk_bytes =
        hex::decode(root_pubkey_hex.trim()).map_err(|e| format!("invalid root pubkey hex: {e}"))?;
    let sig_bytes =
        hex::decode(sig_hex.trim()).map_err(|e| format!("invalid signature hex: {e}"))?;
    UnparsedPublicKey::new(&ED25519, &pk_bytes)
        .verify(payload, &sig_bytes)
        .map_err(|_| "root Ed25519 signature verification failed".to_string())
}

fn sign_policy_with_root(
    root: &Ed25519KeyPair,
    root_pubkey_hex: &str,
    policy: &TrustPolicyDoc,
) -> Result<SignedTrustPolicy, String> {
    let policy_json =
        serde_json::to_string(policy).map_err(|e| format!("serialize trust policy: {e}"))?;
    let policy_sha256 = sha256_hex(policy_json.as_bytes());
    let sig = root.sign(policy_json.as_bytes());
    Ok(SignedTrustPolicy {
        policy_json,
        policy_sha256,
        root_pubkey_hex: root_pubkey_hex.to_string(),
        root_signature_hex: hex::encode(sig.as_ref()),
    })
}

fn sign_keyring_with_root(
    root: &Ed25519KeyPair,
    root_pubkey_hex: &str,
    doc: &GpgKeyringDoc,
) -> Result<SignedGpgKeyring, String> {
    let keyring_json =
        serde_json::to_string(doc).map_err(|e| format!("serialize gpg keyring: {e}"))?;
    let keyring_sha256 = sha256_hex(keyring_json.as_bytes());
    let sig = root.sign(keyring_json.as_bytes());
    Ok(SignedGpgKeyring {
        keyring_json,
        keyring_sha256,
        root_pubkey_hex: root_pubkey_hex.to_string(),
        root_signature_hex: hex::encode(sig.as_ref()),
    })
}

impl TrustPki {
    pub fn load_or_create(
        state_dir: &Path,
        legacy_signing_key_path: &Path,
        mirror_root: &Path,
    ) -> Result<Self, String> {
        let pki_dir = state_dir.join("trust-pki");
        let signing_keys_dir = pki_dir.join("signing-keys");
        let internal_gpg_dir = pki_dir.join("internal-gpg");
        ensure_private_dir(&pki_dir)?;
        ensure_private_dir(&signing_keys_dir)?;

        let root_key_path = pki_dir.join("root.key");
        let root_pub_path = pki_dir.join("root.pub");
        let (root_keypair, root_pubkey_hex) = if root_key_path.exists() {
            load_ed25519_key(&root_key_path)?
        } else {
            let pkcs8 = generate_ed25519_pkcs8()?;
            write_private_key_file(&root_key_path, &pkcs8)?;
            let kp = Ed25519KeyPair::from_pkcs8(&pkcs8)
                .map_err(|_| "parse generated root keypair".to_string())?;
            let pub_hex = hex::encode(kp.public_key().as_ref());
            write_atomic(&root_pub_path, format!("{pub_hex}\n").as_bytes(), 0o644)?;
            (kp, pub_hex)
        };
        if !root_pub_path.exists() {
            write_atomic(
                &root_pub_path,
                format!("{root_pubkey_hex}\n").as_bytes(),
                0o644,
            )?;
        }

        let chain_path = pki_dir.join("trust-chain.json");
        let chain_inner = if chain_path.exists() {
            let raw =
                fs::read(&chain_path).map_err(|e| format!("read {}: {e}", chain_path.display()))?;
            let signed_policy: SignedTrustPolicy = serde_json::from_slice(&raw)
                .map_err(|e| format!("parse {}: {e}", chain_path.display()))?;
            if !signed_policy
                .root_pubkey_hex
                .eq_ignore_ascii_case(&root_pubkey_hex)
            {
                return Err("trust-chain.json root_pubkey_hex mismatch".to_string());
            }
            verify_root_signature(
                &root_pubkey_hex,
                signed_policy.policy_json.as_bytes(),
                &signed_policy.root_signature_hex,
            )?;
            let policy: TrustPolicyDoc = serde_json::from_str(&signed_policy.policy_json)
                .map_err(|e| format!("parse trust policy json: {e}"))?;
            let active_key_path = signing_keys_dir.join(format!("{}.key", policy.active_key_id));
            let (active_keypair, _) = load_ed25519_key(&active_key_path)?;
            ChainInner {
                policy,
                signed_policy,
                active_keypair,
            }
        } else {
            // Bootstrap generation 1 seamlessly from legacy node-ops-signing.key if present.
            let pkcs8 = if legacy_signing_key_path.is_file() {
                let (_, _) = load_ed25519_key(legacy_signing_key_path)?;
                Zeroizing::new(
                    fs::read(legacy_signing_key_path)
                        .map_err(|e| format!("read legacy signing key: {e}"))?,
                )
            } else {
                generate_ed25519_pkcs8()?
            };
            let active_keypair = Ed25519KeyPair::from_pkcs8(&pkcs8)
                .map_err(|_| "invalid initial signing key".to_string())?;
            let active_pub_hex = hex::encode(active_keypair.public_key().as_ref());
            let active_key_id = key_id_from_pubkey_hex(&active_pub_hex);
            let active_key_path = signing_keys_dir.join(format!("{active_key_id}.key"));
            write_private_key_file(&active_key_path, &pkcs8)?;

            let now = unix_now();
            let policy = TrustPolicyDoc {
                schema_version: 1,
                generation: 1,
                issued_at: now,
                expires_at: now.saturating_add(POLICY_VALIDITY_SECS),
                active_key_id: active_key_id.clone(),
                delegated_keys: vec![DelegatedSigningKey {
                    key_id: active_key_id,
                    pubkey_hex: active_pub_hex,
                    label: "initial-server-signing-key".to_string(),
                    not_before: now.saturating_sub(60),
                    not_after: now.saturating_add(DEFAULT_DELEGATION_DAYS * 86_400),
                    revoked: false,
                    revoked_at: None,
                }],
                revoked_key_ids: Vec::new(),
            };
            let signed_policy = sign_policy_with_root(&root_keypair, &root_pubkey_hex, &policy)?;
            let serialized = serde_json::to_vec_pretty(&signed_policy)
                .map_err(|e| format!("serialize trust chain: {e}"))?;
            write_atomic(&chain_path, &serialized, 0o644)?;
            ChainInner {
                policy,
                signed_policy,
                active_keypair,
            }
        };

        // Load or bootstrap Root-signed GPG keyring manifest.
        let keyring_path = pki_dir.join("gpg-keyring.json");
        let keyring_existed = keyring_path.exists();
        let keyring_inner = if keyring_existed {
            let raw = fs::read(&keyring_path)
                .map_err(|e| format!("read {}: {e}", keyring_path.display()))?;
            let signed: SignedGpgKeyring = serde_json::from_slice(&raw)
                .map_err(|e| format!("parse {}: {e}", keyring_path.display()))?;
            if !signed
                .root_pubkey_hex
                .eq_ignore_ascii_case(&root_pubkey_hex)
            {
                return Err("gpg-keyring.json root_pubkey_hex mismatch".to_string());
            }
            verify_root_signature(
                &root_pubkey_hex,
                signed.keyring_json.as_bytes(),
                &signed.root_signature_hex,
            )?;
            let doc: GpgKeyringDoc = serde_json::from_str(&signed.keyring_json)
                .map_err(|e| format!("parse gpg keyring json: {e}"))?;
            KeyringInner { doc, signed }
        } else {
            let doc = GpgKeyringDoc {
                schema_version: 1,
                generation: 1,
                updated_at: unix_now(),
                keys: Vec::new(),
            };
            let signed = sign_keyring_with_root(&root_keypair, &root_pubkey_hex, &doc)?;
            let serialized = serde_json::to_vec_pretty(&signed)
                .map_err(|e| format!("serialize gpg keyring: {e}"))?;
            write_atomic(&keyring_path, &serialized, 0o644)?;
            KeyringInner { doc, signed }
        };

        // Load internal corporate GPG key metadata if previously generated.
        let internal_meta_path = pki_dir.join("internal-gpg-meta.json");
        let internal_meta = if internal_meta_path.is_file() {
            fs::read(&internal_meta_path)
                .ok()
                .and_then(|b| serde_json::from_slice::<InternalGpgMeta>(&b).ok())
        } else {
            None
        };

        let pki = Self {
            pki_dir,
            signing_keys_dir,
            internal_gpg_dir,
            root_keypair,
            root_pubkey_hex,
            chain: RwLock::new(chain_inner),
            keyring: RwLock::new(keyring_inner),
            internal_gpg: RwLock::new(internal_meta),
        };

        // On first bootstrap, pin existing NAS mirror GPG keys into the Root-signed keyring.
        if !keyring_existed && mirror_root.join("keys").is_dir() {
            let _ = pki.sync_mirror_gpg_keys(mirror_root, "system:bootstrap", true);
        }

        Ok(pki)
    }

    pub fn root_pubkey_hex(&self) -> &str {
        &self.root_pubkey_hex
    }

    pub fn active_signing_pubkey_hex(&self) -> String {
        let guard = self.chain.read().unwrap();
        hex::encode(guard.active_keypair.public_key().as_ref())
    }

    pub fn active_signing_key_id(&self) -> String {
        let guard = self.chain.read().unwrap();
        guard.policy.active_key_id.clone()
    }

    pub fn signed_trust_policy(&self) -> SignedTrustPolicy {
        let guard = self.chain.read().unwrap();
        guard.signed_policy.clone()
    }

    pub fn trust_policy_doc(&self) -> TrustPolicyDoc {
        let guard = self.chain.read().unwrap();
        guard.policy.clone()
    }

    /// Signs an `ActionPlan` with the currently active delegated Ed25519 signing key
    /// and embeds the Root-signed `SignedTrustPolicy` so agents verify the full chain.
    pub fn sign_action_plan(&self, plan: &ActionPlan) -> Result<SignedActionEnvelope, String> {
        let guard = self.chain.read().unwrap();
        let now = unix_now();
        let active_entry = guard
            .policy
            .delegated_keys
            .iter()
            .find(|k| k.key_id == guard.policy.active_key_id)
            .ok_or_else(|| "active signing key missing from trust policy".to_string())?;
        if active_entry.revoked || guard.policy.revoked_key_ids.contains(&active_entry.key_id) {
            return Err("active signing key is revoked; rotate signing key first".to_string());
        }
        if now >= active_entry.not_after {
            return Err("active signing key expired; rotate signing key first".to_string());
        }
        let plan_json =
            serde_json::to_string(plan).map_err(|e| format!("serialize action plan: {e}"))?;
        let plan_sha256 = sha256_hex(plan_json.as_bytes());
        let sig = guard.active_keypair.sign(plan_json.as_bytes());
        Ok(SignedActionEnvelope {
            schema_version: 1,
            job_id: plan.job_id.clone(),
            plan_id: plan.plan_id.clone(),
            plan_sha256,
            signature_hex: hex::encode(sig.as_ref()),
            pubkey_hex: active_entry.pubkey_hex.clone(),
            signing_key_id: active_entry.key_id.clone(),
            trust_policy: Some(guard.signed_policy.clone()),
            plan_json,
        })
    }

    /// Signs arbitrary canonical payload bytes using the active Ed25519 signing key.
    /// Returns `(key_id, pubkey_hex, payload_sha256, signature_hex)`.
    pub fn sign_raw_bytes(&self, payload: &[u8]) -> Result<(String, String, String, String), String> {
        let guard = self.chain.read().unwrap();
        let now = unix_now();
        let active_entry = guard
            .policy
            .delegated_keys
            .iter()
            .find(|k| k.key_id == guard.policy.active_key_id)
            .ok_or_else(|| "active signing key missing from trust policy".to_string())?;
        if active_entry.revoked || guard.policy.revoked_key_ids.contains(&active_entry.key_id) {
            return Err("active signing key is revoked; rotate signing key first".to_string());
        }
        if now >= active_entry.not_after {
            return Err("active signing key expired; rotate signing key first".to_string());
        }
        let digest = sha256_hex(payload);
        let sig = guard.active_keypair.sign(payload);
        Ok((
            active_entry.key_id.clone(),
            active_entry.pubkey_hex.clone(),
            digest,
            hex::encode(sig.as_ref()),
        ))
    }

    /// Verifies a raw Ed25519 signature over `payload` using `pubkey_hex`.
    pub fn verify_ed25519_raw(
        payload: &[u8],
        pubkey_hex: &str,
        sig_hex: &str,
    ) -> Result<(), String> {
        let pk_bytes =
            hex::decode(pubkey_hex.trim()).map_err(|e| format!("invalid pubkey_hex: {e}"))?;
        let sig_bytes =
            hex::decode(sig_hex.trim()).map_err(|e| format!("invalid signature_hex: {e}"))?;
        let verifier = ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, pk_bytes);
        verifier
            .verify(payload, &sig_bytes)
            .map_err(|_| "Ed25519 signature verification failed".to_string())
    }

    /// Rotates the server signing key: generates a fresh Ed25519 key, increments policy
    /// generation monotonically, re-signs with the Root key, and persists atomically.
    pub fn rotate_signing_key(
        &self,
        label: &str,
        valid_days: u64,
    ) -> Result<(DelegatedSigningKey, TrustPolicyDoc), String> {
        let mut guard = self.chain.write().unwrap();
        let pkcs8 = generate_ed25519_pkcs8()?;
        let new_kp = Ed25519KeyPair::from_pkcs8(&pkcs8)
            .map_err(|_| "parse rotated signing keypair".to_string())?;
        let new_pub = hex::encode(new_kp.public_key().as_ref());
        let new_id = key_id_from_pubkey_hex(&new_pub);
        let key_path = self.signing_keys_dir.join(format!("{new_id}.key"));
        write_private_key_file(&key_path, &pkcs8)?;

        let now = unix_now();
        let days = valid_days.clamp(7, 3650);
        let new_entry = DelegatedSigningKey {
            key_id: new_id.clone(),
            pubkey_hex: new_pub,
            label: if label.trim().is_empty() {
                format!("rotated-gen-{}", guard.policy.generation + 1)
            } else {
                label.trim().to_string()
            },
            not_before: now.saturating_sub(60),
            not_after: now.saturating_add(days * 86_400),
            revoked: false,
            revoked_at: None,
        };

        let mut next_policy = guard.policy.clone();
        next_policy.generation = next_policy.generation.saturating_add(1);
        next_policy.issued_at = now;
        next_policy.expires_at = now.saturating_add(POLICY_VALIDITY_SECS);
        next_policy.active_key_id = new_id;
        next_policy.delegated_keys.push(new_entry.clone());

        let signed_policy =
            sign_policy_with_root(&self.root_keypair, &self.root_pubkey_hex, &next_policy)?;
        let serialized = serde_json::to_vec_pretty(&signed_policy)
            .map_err(|e| format!("serialize trust chain: {e}"))?;
        write_atomic(&self.pki_dir.join("trust-chain.json"), &serialized, 0o644)?;

        guard.policy = next_policy.clone();
        guard.signed_policy = signed_policy;
        guard.active_keypair = new_kp;
        Ok((new_entry, next_policy))
    }

    /// Permanently revokes a delegated signing key (monotonic revocation list).
    /// If the revoked key was active, automatically rotates to a new active signing key.
    pub fn revoke_signing_key(&self, key_id: &str) -> Result<TrustPolicyDoc, String> {
        let target = key_id.trim();
        let mut guard = self.chain.write().unwrap();
        let idx = guard
            .policy
            .delegated_keys
            .iter()
            .position(|k| k.key_id == target)
            .ok_or_else(|| format!("signing key not found: {target}"))?;

        let now = unix_now();
        let mut next_policy = guard.policy.clone();
        next_policy.delegated_keys[idx].revoked = true;
        next_policy.delegated_keys[idx].revoked_at = Some(now);
        if !next_policy.revoked_key_ids.iter().any(|r| r == target) {
            next_policy.revoked_key_ids.push(target.to_string());
        }

        let mut replacement_kp: Option<Ed25519KeyPair> = None;
        if next_policy.active_key_id == target {
            let pkcs8 = generate_ed25519_pkcs8()?;
            let new_kp = Ed25519KeyPair::from_pkcs8(&pkcs8)
                .map_err(|_| "parse replacement signing keypair".to_string())?;
            let new_pub = hex::encode(new_kp.public_key().as_ref());
            let new_id = key_id_from_pubkey_hex(&new_pub);
            write_private_key_file(&self.signing_keys_dir.join(format!("{new_id}.key")), &pkcs8)?;
            next_policy.active_key_id = new_id.clone();
            next_policy.delegated_keys.push(DelegatedSigningKey {
                key_id: new_id,
                pubkey_hex: new_pub,
                label: format!("auto-rotated-after-revoke-{target}"),
                not_before: now.saturating_sub(60),
                not_after: now.saturating_add(DEFAULT_DELEGATION_DAYS * 86_400),
                revoked: false,
                revoked_at: None,
            });
            replacement_kp = Some(new_kp);
        }

        next_policy.generation = next_policy.generation.saturating_add(1);
        next_policy.issued_at = now;
        next_policy.expires_at = now.saturating_add(POLICY_VALIDITY_SECS);

        let signed_policy =
            sign_policy_with_root(&self.root_keypair, &self.root_pubkey_hex, &next_policy)?;
        let serialized = serde_json::to_vec_pretty(&signed_policy)
            .map_err(|e| format!("serialize trust chain: {e}"))?;
        write_atomic(&self.pki_dir.join("trust-chain.json"), &serialized, 0o644)?;

        guard.policy = next_policy.clone();
        guard.signed_policy = signed_policy;
        if let Some(kp) = replacement_kp {
            guard.active_keypair = kp;
        }
        Ok(next_policy)
    }

    // --- Pillar 2: Root-Signed GPG Keyring Pinning ---

    pub fn gpg_keyring_snapshot(&self) -> (GpgKeyringDoc, SignedGpgKeyring, bool) {
        let guard = self.keyring.read().unwrap();
        let sig_ok = verify_root_signature(
            &self.root_pubkey_hex,
            guard.signed.keyring_json.as_bytes(),
            &guard.signed.root_signature_hex,
        )
        .is_ok();
        (guard.doc.clone(), guard.signed.clone(), sig_ok)
    }

    fn save_keyring_locked(&self, guard: &mut KeyringInner) -> Result<(), String> {
        guard.doc.generation = guard.doc.generation.saturating_add(1);
        guard.doc.updated_at = unix_now();
        let signed = sign_keyring_with_root(&self.root_keypair, &self.root_pubkey_hex, &guard.doc)?;
        let serialized = serde_json::to_vec_pretty(&signed)
            .map_err(|e| format!("serialize gpg keyring: {e}"))?;
        write_atomic(&self.pki_dir.join("gpg-keyring.json"), &serialized, 0o644)?;
        guard.signed = signed;
        Ok(())
    }

    /// Scans `<mirror_root>/keys/*.{gpg,asc}`, inspects fingerprints via `gpg`,
    /// pins new keys, and flags any tampered disk key without overwriting the pin.
    pub fn sync_mirror_gpg_keys(
        &self,
        mirror_root: &Path,
        actor: &str,
        auto_approve: bool,
    ) -> Result<MirrorGpgSyncReport, String> {
        let keys_dir = mirror_root.join("keys");
        let mut scanned = 0usize;
        let mut added = 0usize;
        let mut unchanged = 0usize;
        let mut tamper_warnings = Vec::new();
        let Ok(rd) = fs::read_dir(&keys_dir) else {
            let g = self.keyring.read().unwrap().doc.generation;
            return Ok(MirrorGpgSyncReport {
                scanned: 0,
                added: 0,
                unchanged: 0,
                tamper_warnings: Vec::new(),
                generation: g,
            });
        };

        let mut disk_entries: Vec<(String, String)> = Vec::new();
        for entry in rd.flatten() {
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink()
                || !meta.file_type().is_file()
                || meta.len() > 512 * 1024
            {
                continue;
            }
            let Some(fname) = path.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            let repo_id = if let Some(stem) = fname.strip_suffix(".gpg") {
                stem
            } else if let Some(stem) = fname.strip_suffix(".asc") {
                stem
            } else {
                continue;
            };
            if StorageName::new(repo_id).is_err() {
                continue;
            }
            let Ok(raw) = fs::read_to_string(&path) else {
                continue;
            };
            let normalized = raw.replace("\r\n", "\n").trim().to_string();
            if !normalized.contains("-----BEGIN PGP PUBLIC KEY BLOCK-----")
                || !normalized.contains("-----END PGP PUBLIC KEY BLOCK-----")
            {
                continue;
            }
            disk_entries.push((repo_id.to_string(), normalized));
        }
        disk_entries.sort_by(|a, b| a.0.cmp(&b.0));

        let mut guard = self.keyring.write().unwrap();
        let mut changed = false;
        let now = unix_now();
        for (repo_id, pem) in disk_entries {
            scanned += 1;
            let pem_sha = sha256_hex(pem.as_bytes());
            if let Some(existing) = guard
                .doc
                .keys
                .iter()
                .find(|k| k.repo_id == repo_id && k.source == "nas_mirror")
            {
                if existing.pem_sha256 == pem_sha {
                    unchanged += 1;
                } else {
                    tamper_warnings.push(format!(
                        "{repo_id}: disk SHA-256 ({}) differs from pinned SHA-256 ({})",
                        &pem_sha[..16],
                        &existing.pem_sha256[..16]
                    ));
                }
                continue;
            }

            let parsed = inspect_gpg_pem(&pem).unwrap_or_else(|_| ParsedGpgKeyInfo {
                fingerprint: pem_sha[..40].to_ascii_uppercase(),
                key_id: pem_sha[..16].to_ascii_uppercase(),
                uid: format!("{repo_id} GPG key"),
                algorithm: "PGP".to_string(),
                created_at: None,
                expires_at: None,
            });
            guard.doc.keys.push(GpgKeyEntry {
                repo_id,
                fingerprint: parsed.fingerprint,
                key_id: parsed.key_id,
                uid: parsed.uid,
                algorithm: parsed.algorithm,
                created_at: parsed.created_at,
                expires_at: parsed.expires_at,
                pem_sha256: pem_sha,
                pem,
                status: if auto_approve {
                    "approved".to_string()
                } else {
                    "pending".to_string()
                },
                source: "nas_mirror".to_string(),
                approved_by: if auto_approve {
                    actor.to_string()
                } else {
                    String::new()
                },
                approved_at: if auto_approve { now } else { 0 },
            });
            added += 1;
            changed = true;
        }

        if changed {
            self.save_keyring_locked(&mut guard)?;
        }
        Ok(MirrorGpgSyncReport {
            scanned,
            added,
            unchanged,
            tamper_warnings,
            generation: guard.doc.generation,
        })
    }

    pub fn import_custom_gpg_key(
        &self,
        repo_id: &str,
        raw_pem: &str,
        actor: &str,
        approve: bool,
        source: &str,
    ) -> Result<GpgKeyEntry, String> {
        let rid = repo_id.trim();
        if rid != "*" && StorageName::new(rid).is_err() {
            return Err(format!("invalid repo_id for GPG key: {rid}"));
        }
        let pem = raw_pem.replace("\r\n", "\n").trim().to_string();
        if pem.len() > 512 * 1024
            || !pem.contains("-----BEGIN PGP PUBLIC KEY BLOCK-----")
            || !pem.contains("-----END PGP PUBLIC KEY BLOCK-----")
        {
            return Err("invalid ASCII-armored PGP public key block".to_string());
        }
        let parsed = inspect_gpg_pem(&pem)?;
        let pem_sha256 = sha256_hex(pem.as_bytes());
        let now = unix_now();
        let entry = GpgKeyEntry {
            repo_id: rid.to_string(),
            fingerprint: parsed.fingerprint,
            key_id: parsed.key_id,
            uid: parsed.uid,
            algorithm: parsed.algorithm,
            created_at: parsed.created_at,
            expires_at: parsed.expires_at,
            pem_sha256: pem_sha256.clone(),
            pem,
            status: if approve {
                "approved".to_string()
            } else {
                "pending".to_string()
            },
            source: source.to_string(),
            approved_by: if approve {
                actor.to_string()
            } else {
                String::new()
            },
            approved_at: if approve { now } else { 0 },
        };

        let mut guard = self.keyring.write().unwrap();
        if let Some(existing) = guard
            .doc
            .keys
            .iter_mut()
            .find(|k| k.repo_id == rid && k.fingerprint == entry.fingerprint)
        {
            *existing = entry.clone();
        } else {
            guard.doc.keys.push(entry.clone());
        }
        self.save_keyring_locked(&mut guard)?;
        Ok(entry)
    }

    pub fn set_gpg_key_status(
        &self,
        repo_id: &str,
        fingerprint: &str,
        new_status: &str,
        actor: &str,
    ) -> Result<GpgKeyEntry, String> {
        if !matches!(new_status, "approved" | "revoked") {
            return Err(format!("unsupported GPG key status: {new_status}"));
        }
        let fp_upper = fingerprint.trim().to_ascii_uppercase();
        let rid = repo_id.trim();
        let mut guard = self.keyring.write().unwrap();
        let entry = guard
            .doc
            .keys
            .iter_mut()
            .find(|k| {
                k.fingerprint.eq_ignore_ascii_case(&fp_upper)
                    && (rid.is_empty() || k.repo_id == rid)
            })
            .ok_or_else(|| format!("GPG key not found: {fingerprint}"))?;
        entry.status = new_status.to_string();
        entry.approved_by = actor.to_string();
        entry.approved_at = unix_now();
        let out = entry.clone();
        self.save_keyring_locked(&mut guard)?;
        Ok(out)
    }

    /// Fail-closed GPG key collector for signed ActionPlans:
    /// 1) Verifies Root Ed25519 signature over the GPG keyring manifest.
    /// 2) For every repo in `repos`, verifies disk key integrity against pinned SHA-256,
    ///    status == "approved", and non-expiry. Rejects tampered, revoked, expired, or
    ///    unapproved keys!
    /// 3) Includes any approved internal corporate signing keys (`repo_id == "*"`).
    pub fn verify_and_collect_gpg_keys(
        &self,
        mirror_root: &Path,
        repos: &[String],
        now: u64,
    ) -> Result<Vec<String>, String> {
        let guard = self.keyring.read().unwrap();
        verify_root_signature(
            &self.root_pubkey_hex,
            guard.signed.keyring_json.as_bytes(),
            &guard.signed.root_signature_hex,
        )
        .map_err(|e| format!("gpg_keyring_signature_invalid: {e}"))?;

        let keys_dir = mirror_root.join("keys");
        let mut out_pems = Vec::new();
        let mut seen_hashes = HashSet::new();

        for repo_spec in repos {
            let trimmed = repo_spec.trim();
            if StorageName::new(trimmed).is_err() {
                continue;
            }
            let disk_pem = read_disk_repo_key(&keys_dir, trimmed)?;
            let matching: Vec<&GpgKeyEntry> = guard
                .doc
                .keys
                .iter()
                .filter(|k| k.repo_id == trimmed)
                .collect();

            if let Some(ref raw_disk) = disk_pem {
                let disk_sha = sha256_hex(raw_disk.as_bytes());
                if matching.is_empty() {
                    return Err(format!(
                        "gpg_key_unapproved: repository '{trimmed}' has a GPG key on disk that is not pinned/approved in the Root-signed keyring"
                    ));
                }
                let mut matched_approved = false;
                let mut saw_revoked = false;
                let mut saw_pending = false;
                let mut saw_expired = false;
                for entry in &matching {
                    if entry.pem_sha256 != disk_sha {
                        continue;
                    }
                    if entry.status == "revoked" {
                        saw_revoked = true;
                        continue;
                    }
                    if entry.status != "approved" {
                        saw_pending = true;
                        continue;
                    }
                    if entry.expires_at.is_some_and(|exp| exp > 0 && now >= exp) {
                        saw_expired = true;
                        continue;
                    }
                    matched_approved = true;
                    if seen_hashes.insert(entry.pem_sha256.clone()) {
                        out_pems.push(entry.pem.clone());
                    }
                }
                if !matched_approved {
                    if saw_revoked {
                        return Err(format!(
                            "gpg_key_revoked: GPG key for repository '{trimmed}' has been revoked"
                        ));
                    }
                    if saw_expired {
                        return Err(format!(
                            "gpg_key_expired: GPG key for repository '{trimmed}' has expired"
                        ));
                    }
                    if saw_pending {
                        return Err(format!(
                            "gpg_key_unapproved: GPG key for repository '{trimmed}' is pending administrator approval"
                        ));
                    }
                    return Err(format!(
                        "gpg_key_tampered: disk GPG key for repository '{trimmed}' (sha256={}) does not match Root-signed pinned keyring",
                        &disk_sha[..16]
                    ));
                }
            } else {
                // Custom/remote repo without a NAS mirror disk key file: use approved pinned keys if present.
                for entry in &matching {
                    if entry.status == "revoked" {
                        return Err(format!(
                            "gpg_key_revoked: custom GPG key for repository '{trimmed}' has been revoked"
                        ));
                    }
                    if entry.status != "approved" {
                        return Err(format!(
                            "gpg_key_unapproved: custom GPG key for repository '{trimmed}' is pending approval"
                        ));
                    }
                    if entry.expires_at.is_some_and(|exp| exp > 0 && now >= exp) {
                        return Err(format!(
                            "gpg_key_expired: custom GPG key for repository '{trimmed}' has expired"
                        ));
                    }
                    if seen_hashes.insert(entry.pem_sha256.clone()) {
                        out_pems.push(entry.pem.clone());
                    }
                }
            }
        }

        // Include approved global corporate/internal signing keys (repo_id == "*").
        for entry in guard.doc.keys.iter().filter(|k| k.repo_id == "*") {
            if entry.status == "approved"
                && !entry.expires_at.is_some_and(|exp| exp > 0 && now >= exp)
                && seen_hashes.insert(entry.pem_sha256.clone())
            {
                out_pems.push(entry.pem.clone());
            }
        }

        Ok(out_pems)
    }

    // --- Pillar 3: Internal Corporate GPG Key & RPM v4 Signer ---

    pub fn internal_gpg_meta(&self) -> Option<InternalGpgMeta> {
        self.internal_gpg.read().unwrap().clone()
    }

    pub fn init_internal_gpg_key(
        &self,
        name: &str,
        email: &str,
        expire_days: u32,
        actor: &str,
    ) -> Result<InternalGpgMeta, String> {
        ensure_private_dir(&self.internal_gpg_dir)?;
        let clean_name = sanitize_gpg_field(if name.trim().is_empty() {
            "RHEL Manager Internal Package Signing Key"
        } else {
            name.trim()
        })?;
        let clean_email = sanitize_gpg_field(if email.trim().is_empty() {
            "rpm-sign@rhel-manager.local"
        } else {
            email.trim()
        })?;
        let expire_spec = if expire_days == 0 {
            "0".to_string()
        } else {
            format!("{}d", expire_days.clamp(30, 3650))
        };

        let batch = format!(
            "Key-Type: RSA\n\
             Key-Length: 4096\n\
             Key-Usage: sign\n\
             Name-Real: {clean_name}\n\
             Name-Email: {clean_email}\n\
             Expire-Date: {expire_spec}\n\
             %no-protection\n\
             %commit\n"
        );

        let mut child = Command::new("gpg")
            .arg("--homedir")
            .arg(&self.internal_gpg_dir)
            .args(["--batch", "--gen-key"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("spawn gpg --gen-key: {e}"))?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(batch.as_bytes())
                .map_err(|e| format!("write gpg batch: {e}"))?;
        }
        let out = child
            .wait_with_output()
            .map_err(|e| format!("wait gpg --gen-key: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "gpg --gen-key failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }

        // Export the newly generated public key matching the UID.
        let exp = Command::new("gpg")
            .arg("--homedir")
            .arg(&self.internal_gpg_dir)
            .args(["--batch", "--armor", "--export", &clean_email])
            .output()
            .map_err(|e| format!("gpg --export: {e}"))?;
        if !exp.status.success() || exp.stdout.is_empty() {
            return Err(format!(
                "gpg --export failed: {}",
                String::from_utf8_lossy(&exp.stderr).trim()
            ));
        }
        let public_key_pem = String::from_utf8_lossy(&exp.stdout)
            .replace("\r\n", "\n")
            .trim()
            .to_string();
        let parsed = inspect_gpg_pem(&public_key_pem)?;
        let meta = InternalGpgMeta {
            fingerprint: parsed.fingerprint.clone(),
            key_id: parsed.key_id.clone(),
            uid: parsed.uid.clone(),
            algorithm: parsed.algorithm.clone(),
            created_at: parsed.created_at,
            expires_at: parsed.expires_at,
            public_key_pem: public_key_pem.clone(),
        };

        let meta_bytes = serde_json::to_vec_pretty(&meta)
            .map_err(|e| format!("serialize internal gpg meta: {e}"))?;
        write_atomic(
            &self.pki_dir.join("internal-gpg-meta.json"),
            &meta_bytes,
            0o644,
        )?;
        *self.internal_gpg.write().unwrap() = Some(meta.clone());

        // Pin & approve corporate public key globally ("*") in the Root-signed GPG keyring.
        self.import_custom_gpg_key("*", &public_key_pem, actor, true, "internal_signing")?;
        Ok(meta)
    }

    fn gpg_detach_sign(&self, fingerprint: &str, data: &[u8]) -> Result<Vec<u8>, String> {
        let mut child = Command::new("gpg")
            .arg("--homedir")
            .arg(&self.internal_gpg_dir)
            .args([
                "--batch",
                "--yes",
                "--no-armor",
                "--digest-algo",
                "SHA256",
                "--local-user",
                fingerprint,
                "--detach-sign",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("spawn gpg --detach-sign: {e}"))?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(data)
                .map_err(|e| format!("write data to gpg: {e}"))?;
        }
        let out = child
            .wait_with_output()
            .map_err(|e| format!("wait gpg --detach-sign: {e}"))?;
        if !out.status.success() || out.stdout.is_empty() {
            return Err(format!(
                "gpg --detach-sign failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        Ok(out.stdout)
    }

    /// Signs a binary RPM v4 file using the internal corporate GPG signing key.
    /// Writes RPMSIGTAG_RSA (268), RPMSIGTAG_SHA256 (273), RPMSIGTAG_PGP (1002),
    /// RPMSIGTAG_SIZE (1000) and the immutable region trailer (62).
    pub fn sign_rpm_bytes(&self, rpm_bytes: &[u8]) -> Result<(Vec<u8>, SignedRpmReport), String> {
        let meta = self
            .internal_gpg_meta()
            .ok_or_else(|| "internal GPG signing key not initialized yet".to_string())?;
        let parsed = parse_rpm_v4_sections(rpm_bytes)?;
        let header_bytes = &rpm_bytes[parsed.hdr_start..parsed.hdr_end];
        let header_and_payload = &rpm_bytes[parsed.hdr_start..];
        let header_sha256 = sha256_hex(header_bytes);

        let rsa_header_sig = self.gpg_detach_sign(&meta.fingerprint, header_bytes)?;
        let pgp_full_sig = self.gpg_detach_sign(&meta.fingerprint, header_and_payload)?;

        let new_sig_header = build_signed_rpm_sig_header(
            &parsed.preserved_tags,
            &rsa_header_sig,
            &pgp_full_sig,
            &header_sha256,
            header_and_payload.len(),
        )?;

        let mut signed = Vec::with_capacity(96 + new_sig_header.len() + header_and_payload.len());
        signed.extend_from_slice(&rpm_bytes[..96]);
        signed.extend_from_slice(&new_sig_header);
        signed.extend_from_slice(header_and_payload);
        let signed_sha256 = sha256_hex(&signed);

        Ok((
            signed,
            SignedRpmReport {
                fingerprint: meta.fingerprint,
                key_id: meta.key_id,
                original_size: rpm_bytes.len(),
                signed_size: 96 + new_sig_header.len() + header_and_payload.len(),
                signed_sha256,
                header_sha256,
            },
        ))
    }

    /// Signs all `.rpm` files inside a local custom repository directory and refreshes
    /// `repodata/primary.xml.gz` + `repodata/repomd.xml` checksums and sizes.
    pub fn sign_local_repo_dir(&self, repo_dir: &Path) -> Result<(usize, Vec<String>), String> {
        if !repo_dir.is_dir() {
            return Err(format!(
                "repository directory not found: {}",
                repo_dir.display()
            ));
        }
        let mut rpm_paths = Vec::new();
        collect_rpm_files(repo_dir, &mut rpm_paths)?;
        if rpm_paths.is_empty() {
            return Err("no .rpm files found in repository directory".to_string());
        }

        let mut sha_rewrites: BTreeMap<String, (String, usize, usize)> = BTreeMap::new();
        let mut signed_names = Vec::new();
        for path in &rpm_paths {
            let orig = fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
            let orig_sha = sha256_hex(&orig);
            let (signed_bytes, report) = self.sign_rpm_bytes(&orig)?;
            write_atomic(path, &signed_bytes, 0o644)?;
            sha_rewrites.insert(
                orig_sha,
                (
                    report.signed_sha256,
                    report.original_size,
                    report.signed_size,
                ),
            );
            if let Some(name) = path.file_name().and_then(|s| s.to_str()) {
                signed_names.push(name.to_string());
            }
        }

        refresh_local_repodata_after_sign(repo_dir, &sha_rewrites)?;
        Ok((signed_names.len(), signed_names))
    }
}

fn sanitize_gpg_field(raw: &str) -> Result<String, String> {
    if raw.is_empty()
        || raw.len() > 120
        || raw.contains('\n')
        || raw.contains('\r')
        || raw.contains('\0')
        || raw.contains('%')
    {
        return Err("invalid characters in GPG key identity field".to_string());
    }
    Ok(raw.to_string())
}

fn read_disk_repo_key(keys_dir: &Path, repo_id: &str) -> Result<Option<String>, String> {
    for ext in ["gpg", "asc"] {
        let cand = keys_dir.join(format!("{repo_id}.{ext}"));
        let Ok(meta) = fs::symlink_metadata(&cand) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(format!(
                "gpg_key_tampered: key file {} is not a regular file",
                cand.display()
            ));
        }
        if meta.len() > 512 * 1024 {
            return Err(format!(
                "gpg_key_tampered: key file {} exceeds 512 KiB limit",
                cand.display()
            ));
        }
        let raw =
            fs::read_to_string(&cand).map_err(|e| format!("read key {}: {e}", cand.display()))?;
        return Ok(Some(raw.replace("\r\n", "\n").trim().to_string()));
    }
    Ok(None)
}

pub fn inspect_gpg_pem(pem: &str) -> Result<ParsedGpgKeyInfo, String> {
    let tmp_home = tempfile::tempdir().map_err(|e| format!("create tmp gnupghome: {e}"))?;
    let _ = fs::set_permissions(tmp_home.path(), fs::Permissions::from_mode(0o700));
    let mut child = Command::new("gpg")
        .arg("--homedir")
        .arg(tmp_home.path())
        .args([
            "--batch",
            "--with-colons",
            "--with-fingerprint",
            "--show-keys",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("spawn gpg --show-keys: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(pem.as_bytes())
            .map_err(|e| format!("write gpg stdin: {e}"))?;
    }
    let out = child
        .wait_with_output()
        .map_err(|e| format!("wait gpg --show-keys: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "invalid OpenPGP key: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    parse_gpg_colons(&text)
}

fn parse_gpg_colons(text: &str) -> Result<ParsedGpgKeyInfo, String> {
    let mut fingerprint = String::new();
    let mut key_id = String::new();
    let mut uid = String::new();
    let mut algorithm = String::new();
    let mut created_at: Option<u64> = None;
    let mut expires_at: Option<u64> = None;
    let mut saw_pub = false;

    for line in text.lines() {
        let fields: Vec<&str> = line.split(':').collect();
        if fields.is_empty() {
            continue;
        }
        match fields[0] {
            "pub" if !saw_pub => {
                saw_pub = true;
                let bits = fields.get(2).copied().unwrap_or("");
                let algo_num = fields.get(3).copied().unwrap_or("");
                let algo_name = match algo_num {
                    "1" | "2" | "3" => "RSA",
                    "17" => "DSA",
                    "19" => "ECDSA",
                    "22" => "EdDSA",
                    other => other,
                };
                algorithm = if bits.is_empty() {
                    algo_name.to_string()
                } else {
                    format!("{algo_name}-{bits}")
                };
                key_id = fields.get(4).copied().unwrap_or("").to_ascii_uppercase();
                created_at = fields.get(5).and_then(|s| s.parse::<u64>().ok());
                expires_at = fields
                    .get(6)
                    .filter(|s| !s.is_empty())
                    .and_then(|s| s.parse::<u64>().ok());
            }
            "fpr" if saw_pub && fingerprint.is_empty() => {
                if let Some(fp) = fields.get(9) {
                    fingerprint = fp.trim().to_ascii_uppercase();
                }
            }
            "uid" if saw_pub && uid.is_empty() => {
                if let Some(u) = fields.get(9) {
                    uid = u.replace("\\x3a", ":").trim().to_string();
                }
            }
            _ => {}
        }
    }

    if !saw_pub || fingerprint.is_empty() {
        return Err("no OpenPGP public key found in PEM block".to_string());
    }
    if key_id.is_empty() && fingerprint.len() >= 16 {
        key_id = fingerprint[fingerprint.len() - 16..].to_string();
    }
    Ok(ParsedGpgKeyInfo {
        fingerprint,
        key_id,
        uid,
        algorithm,
        created_at,
        expires_at,
    })
}

// --- Pure-Rust RPM v4 Binary Header & Signature Writer ---

#[derive(Clone)]
struct RpmRawTag {
    tag: u32,
    typ: u32,
    count: u32,
    data: Vec<u8>,
}

struct ParsedRpmSections {
    hdr_start: usize,
    hdr_end: usize,
    preserved_tags: Vec<RpmRawTag>,
}

fn read_be_u32(slice: &[u8], off: usize) -> Result<u32, String> {
    let bytes: [u8; 4] = slice
        .get(off..off + 4)
        .ok_or_else(|| "truncated RPM header".to_string())?
        .try_into()
        .map_err(|_| "slice len".to_string())?;
    Ok(u32::from_be_bytes(bytes))
}

fn rpm_tag_byte_len(typ: u32, count: u32, store: &[u8], off: usize) -> Result<usize, String> {
    let c = count as usize;
    match typ {
        0 => Ok(0),
        1 | 2 | 7 => Ok(c),
        3 => Ok(c.saturating_mul(2)),
        4 => Ok(c.saturating_mul(4)),
        5 => Ok(c.saturating_mul(8)),
        6 | 8 | 9 => {
            let mut pos = off;
            let strings = if typ == 6 { 1 } else { c };
            for _ in 0..strings {
                let nul = store
                    .get(pos..)
                    .and_then(|s| s.iter().position(|&b| b == 0))
                    .ok_or_else(|| "unterminated RPM string tag".to_string())?;
                pos += nul + 1;
            }
            Ok(pos - off)
        }
        _ => Err(format!("unsupported RPM tag type {typ}")),
    }
}

fn parse_rpm_v4_sections(rpm: &[u8]) -> Result<ParsedRpmSections, String> {
    if rpm.len() < 96 + 16 || rpm[..4] != [0xed, 0xab, 0xee, 0xdb] {
        return Err("input is not a valid RPM v4 file".to_string());
    }
    let sig_pos = 96usize;
    if rpm[sig_pos..sig_pos + 4] != [0x8e, 0xad, 0xe8, 0x01] {
        return Err("invalid RPM signature header magic".to_string());
    }
    let sig_nindex = read_be_u32(rpm, sig_pos + 8)? as usize;
    let sig_hsize = read_be_u32(rpm, sig_pos + 12)? as usize;
    let sig_store_start = sig_pos
        .checked_add(16)
        .and_then(|v| v.checked_add(sig_nindex.checked_mul(16)?))
        .ok_or_else(|| "RPM signature header overflow".to_string())?;
    let sig_end = sig_store_start
        .checked_add(sig_hsize)
        .ok_or_else(|| "RPM signature store overflow".to_string())?;
    if sig_end > rpm.len() {
        return Err("truncated RPM signature header".to_string());
    }
    let store = &rpm[sig_store_start..sig_end];

    let mut preserved = Vec::new();
    let keep_tags: BTreeSet<u32> = [269, 1004, 1007].into_iter().collect();
    for i in 0..sig_nindex {
        let eoff = sig_pos + 16 + i * 16;
        let tag = read_be_u32(rpm, eoff)?;
        let typ = read_be_u32(rpm, eoff + 4)?;
        let off = read_be_u32(rpm, eoff + 8)? as usize;
        let cnt = read_be_u32(rpm, eoff + 12)?;
        if keep_tags.contains(&tag) {
            if let Ok(len) = rpm_tag_byte_len(typ, cnt, store, off) {
                if let Some(bytes) = store.get(off..off + len) {
                    preserved.push(RpmRawTag {
                        tag,
                        typ,
                        count: cnt,
                        data: bytes.to_vec(),
                    });
                }
            }
        }
    }

    let pad = (8 - (sig_end % 8)) % 8;
    let hdr_start = sig_end + pad;
    if hdr_start + 16 > rpm.len() || rpm[hdr_start..hdr_start + 4] != [0x8e, 0xad, 0xe8, 0x01] {
        return Err("invalid RPM immutable header magic".to_string());
    }
    let hdr_nindex = read_be_u32(rpm, hdr_start + 8)? as usize;
    let hdr_hsize = read_be_u32(rpm, hdr_start + 12)? as usize;
    let hdr_end = hdr_start
        .checked_add(16)
        .and_then(|v| v.checked_add(hdr_nindex.checked_mul(16)?))
        .and_then(|v| v.checked_add(hdr_hsize))
        .ok_or_else(|| "RPM header overflow".to_string())?;
    if hdr_end > rpm.len() {
        return Err("truncated RPM immutable header".to_string());
    }

    Ok(ParsedRpmSections {
        hdr_start,
        hdr_end,
        preserved_tags: preserved,
    })
}

fn build_signed_rpm_sig_header(
    preserved: &[RpmRawTag],
    rsa_header_sig: &[u8],
    pgp_full_sig: &[u8],
    header_sha256: &str,
    header_and_payload_len: usize,
) -> Result<Vec<u8>, String> {
    let mut tags: Vec<RpmRawTag> = Vec::new();
    // Preserve MD5 (1004), PAYLOADSIZE (1007), SHA1 (269) if present.
    tags.extend_from_slice(preserved);

    // 268 = RPMSIGTAG_RSA (OpenPGP signature over immutable header)
    tags.push(RpmRawTag {
        tag: 268,
        typ: 7,
        count: u32::try_from(rsa_header_sig.len()).map_err(|_| "rsa sig too large")?,
        data: rsa_header_sig.to_vec(),
    });
    // 273 = RPMSIGTAG_SHA256 (hex SHA-256 of immutable header, NUL-terminated STRING)
    let mut sha_bytes = header_sha256.as_bytes().to_vec();
    sha_bytes.push(0);
    tags.push(RpmRawTag {
        tag: 273,
        typ: 6,
        count: 1,
        data: sha_bytes,
    });
    // 1000 = RPMSIGTAG_SIZE (or 270 LONGSIZE if > 4 GiB)
    if let Ok(sz32) = u32::try_from(header_and_payload_len) {
        tags.push(RpmRawTag {
            tag: 1000,
            typ: 4,
            count: 1,
            data: sz32.to_be_bytes().to_vec(),
        });
    } else {
        tags.push(RpmRawTag {
            tag: 270,
            typ: 5,
            count: 1,
            data: (header_and_payload_len as u64).to_be_bytes().to_vec(),
        });
    }
    // 1002 = RPMSIGTAG_PGP (OpenPGP signature over header + payload)
    tags.push(RpmRawTag {
        tag: 1002,
        typ: 7,
        count: u32::try_from(pgp_full_sig.len()).map_err(|_| "pgp sig too large")?,
        data: pgp_full_sig.to_vec(),
    });

    tags.sort_by_key(|t| t.tag);
    // Total entries = 1 (immutable region tag 62) + tags.len()
    let total_entries = tags.len() + 1;

    let mut store = Vec::new();
    let mut entries: Vec<(u32, u32, u32, u32)> = Vec::with_capacity(total_entries);
    // Reserve index 0 for tag 62 (immutable region trailer placed at end of store).
    for t in &tags {
        let align = match t.typ {
            3 => 2usize,
            4 => 4usize,
            5 => 8usize,
            _ => 1usize,
        };
        if align > 1 {
            let rem = store.len() % align;
            if rem != 0 {
                store.resize(store.len() + (align - rem), 0);
            }
        }
        let off = u32::try_from(store.len()).map_err(|_| "signature store overflow")?;
        store.extend_from_slice(&t.data);
        entries.push((t.tag, t.typ, off, t.count));
    }

    // Append tag 62 (RPMTAG_HEADERSIGNATURES) immutable region trailer (16 bytes).
    let region_off = u32::try_from(store.len()).map_err(|_| "region offset overflow")?;
    let neg_region_bytes = -((total_entries as i32) * 16);
    store.extend_from_slice(&62u32.to_be_bytes());
    store.extend_from_slice(&7u32.to_be_bytes());
    store.extend_from_slice(&neg_region_bytes.to_be_bytes());
    store.extend_from_slice(&16u32.to_be_bytes());

    let mut out = Vec::new();
    out.extend_from_slice(&[0x8e, 0xad, 0xe8, 0x01, 0x00, 0x00, 0x00, 0x00]);
    out.extend_from_slice(&(total_entries as u32).to_be_bytes());
    out.extend_from_slice(&(store.len() as u32).to_be_bytes());
    // Index entry 0: tag 62
    out.extend_from_slice(&62u32.to_be_bytes());
    out.extend_from_slice(&7u32.to_be_bytes());
    out.extend_from_slice(&region_off.to_be_bytes());
    out.extend_from_slice(&16u32.to_be_bytes());
    // Remaining entries in ascending tag order
    for (tag, typ, off, cnt) in entries {
        out.extend_from_slice(&tag.to_be_bytes());
        out.extend_from_slice(&typ.to_be_bytes());
        out.extend_from_slice(&off.to_be_bytes());
        out.extend_from_slice(&cnt.to_be_bytes());
    }
    out.extend_from_slice(&store);

    // Pad signature header section to 8-byte boundary (relative to start of file, 96 is multiple of 8).
    let rem = out.len() % 8;
    if rem != 0 {
        out.resize(out.len() + (8 - rem), 0);
    }
    Ok(out)
}

fn collect_rpm_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let rd = fs::read_dir(dir).map_err(|e| format!("read_dir {}: {e}", dir.display()))?;
    for entry in rd.flatten() {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            if path.file_name().and_then(|s| s.to_str()) == Some("repodata") {
                continue;
            }
            collect_rpm_files(&path, out)?;
        } else if meta.is_file()
            && path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("rpm"))
        {
            out.push(path);
        }
    }
    Ok(())
}

fn refresh_local_repodata_after_sign(
    repo_dir: &Path,
    rewrites: &BTreeMap<String, (String, usize, usize)>,
) -> Result<(), String> {
    let repomd_path = repo_dir.join("repodata/repomd.xml");
    if !repomd_path.is_file() {
        return Ok(());
    }
    let repomd_xml =
        fs::read_to_string(&repomd_path).map_err(|e| format!("read repomd.xml: {e}"))?;
    // Find primary.xml.gz path in repodata/
    let rd =
        fs::read_dir(repo_dir.join("repodata")).map_err(|e| format!("read repodata dir: {e}"))?;
    let mut primary_gz_path: Option<PathBuf> = None;
    for entry in rd.flatten() {
        let p = entry.path();
        if let Some(name) = p.file_name().and_then(|s| s.to_str()) {
            if name.ends_with("primary.xml.gz") {
                primary_gz_path = Some(p);
                break;
            }
        }
    }
    let Some(primary_path) = primary_gz_path else {
        return Ok(());
    };
    let old_gz = fs::read(&primary_path).map_err(|e| format!("read primary.xml.gz: {e}"))?;
    let old_gz_sha = sha256_hex(&old_gz);
    let mut dec = GzDecoder::new(old_gz.as_slice());
    let mut xml = String::new();
    std::io::Read::read_to_string(&mut dec, &mut xml)
        .map_err(|e| format!("decompress primary.xml.gz: {e}"))?;
    let old_open_sha = sha256_hex(xml.as_bytes());

    for (old_sha, (new_sha, old_sz, new_sz)) in rewrites {
        if xml.contains(old_sha) {
            xml = xml.replace(old_sha, new_sha);
            let old_attr = format!("package=\"{old_sz}\"");
            let new_attr = format!("package=\"{new_sz}\"");
            xml = xml.replacen(&old_attr, &new_attr, 1);
        }
    }

    let new_open_sha = sha256_hex(xml.as_bytes());
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(xml.as_bytes())
        .map_err(|e| format!("compress primary.xml.gz: {e}"))?;
    let new_gz = enc
        .finish()
        .map_err(|e| format!("finish primary.xml.gz: {e}"))?;
    let new_gz_sha = sha256_hex(&new_gz);
    write_atomic(&primary_path, &new_gz, 0o644)?;

    let updated_repomd = repomd_xml
        .replace(&old_gz_sha, &new_gz_sha)
        .replace(&old_open_sha, &new_open_sha);
    write_atomic(&repomd_path, updated_repomd.as_bytes(), 0o644)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_chain_rotation_and_revocation_preserve_monotonic_generation() {
        let tmp = tempfile::tempdir().unwrap();
        let mirror = tmp.path().join("mirror");
        let pki =
            TrustPki::load_or_create(tmp.path(), &tmp.path().join("legacy.key"), &mirror).unwrap();
        let p1 = pki.trust_policy_doc();
        assert_eq!(p1.generation, 1);
        let k1 = p1.active_key_id.clone();

        let (k2_entry, p2) = pki.rotate_signing_key("ops-rotation", 90).unwrap();
        assert_eq!(p2.generation, 2);
        assert_ne!(k2_entry.key_id, k1);
        assert_eq!(p2.active_key_id, k2_entry.key_id);

        // Revoking the active key auto-rotates and records monotonic revocation.
        let p3 = pki.revoke_signing_key(&k2_entry.key_id).unwrap();
        assert_eq!(p3.generation, 3);
        assert!(p3.revoked_key_ids.contains(&k2_entry.key_id));
        assert_ne!(p3.active_key_id, k2_entry.key_id);

        let signed = pki.signed_trust_policy();
        verify_root_signature(
            pki.root_pubkey_hex(),
            signed.policy_json.as_bytes(),
            &signed.root_signature_hex,
        )
        .unwrap();
    }

    #[test]
    fn gpg_keyring_pinning_detects_tampering_and_revocation_fail_closed() {
        let tmp = tempfile::tempdir().unwrap();
        let mirror = tmp.path().join("mirror");
        let keys_dir = mirror.join("keys");
        fs::create_dir_all(&keys_dir).unwrap();

        // Generate a real test GPG key via TrustPki internal key helper so gpg --show-keys works.
        let pki =
            TrustPki::load_or_create(tmp.path(), &tmp.path().join("legacy.key"), &mirror).unwrap();
        let corp = pki
            .init_internal_gpg_key("Test Corp Key", "corp@test.local", 365, "admin")
            .unwrap();
        fs::write(keys_dir.join("test-repo.gpg"), &corp.public_key_pem).unwrap();

        // Unpinned key on disk must be rejected fail-closed!
        let err = pki
            .verify_and_collect_gpg_keys(&mirror, &["test-repo".to_string()], unix_now())
            .unwrap_err();
        assert!(err.contains("gpg_key_unapproved"), "{err}");

        // Sync & approve pins the key under Root Ed25519 signature.
        let rep = pki.sync_mirror_gpg_keys(&mirror, "admin", true).unwrap();
        assert_eq!(rep.added, 1);
        let collected = pki
            .verify_and_collect_gpg_keys(&mirror, &["test-repo".to_string()], unix_now())
            .unwrap();
        assert!(!collected.is_empty());

        // Tampering the disk key must be detected and rejected fail-closed!
        fs::write(
            keys_dir.join("test-repo.gpg"),
            format!("{}\n# tampered", corp.public_key_pem),
        )
        .unwrap();
        let err2 = pki
            .verify_and_collect_gpg_keys(&mirror, &["test-repo".to_string()], unix_now())
            .unwrap_err();
        assert!(err2.contains("gpg_key_tampered"), "{err2}");

        // Restore disk key and revoke -> must be rejected as revoked!
        fs::write(keys_dir.join("test-repo.gpg"), &corp.public_key_pem).unwrap();
        pki.set_gpg_key_status("test-repo", &corp.fingerprint, "revoked", "admin")
            .unwrap();
        let err3 = pki
            .verify_and_collect_gpg_keys(&mirror, &["test-repo".to_string()], unix_now())
            .unwrap_err();
        assert!(err3.contains("gpg_key_revoked"), "{err3}");
    }
}

# Signed patch plans and offline bundles

This standalone Rust library implements the cryptographic part of SPEC §§1.9, 4.4, 4.8–4.9 and ACCEPTANCE PATCH-02/03/05, AIR-02/13 and OPS-07. Its input is bytes, a UTC clock value and locally provisioned trust state. Its outputs are authenticated data, proposed journal updates or a typed error. The library uses Ed25519 strict verification from ed25519-dalek and streaming SHA-256 for content-addressed blobs.

## Signed bytes, version 1

Transport uses compact UTF-8 JSON, without a BOM, whitespace or trailing newline. Every envelope and journal starts with integer `schema_version` equal to 1. Struct fields follow declaration order. IDs and RPM fields use the constrained ASCII alphabets in `model.rs`. Binary fields and map keys use lowercase, fixed-width hex. A key ID is its 32-byte Ed25519 public key. Times are unsigned Unix seconds and expiration is exclusive.

Use `encode` for transport and `decode_policy`, `decode_plan` or `decode_bundle` at the receiving boundary. Decoders require the original input to equal its canonical re-encoding and reject unknown fields, duplicate entries, unsupported versions and documents over 4 MiB. This also prevents discrepancies between consumers that handle duplicate JSON keys differently.

The Ed25519 message is the canonical JSON encoding of one of these arrays.

| Signed item | Array in field order |
|---|---|
| Root delegation | `["rhel-manager/key-policy/v1", policy]` |
| Plan | `["rhel-manager/patch-plan/v1", key_id, signed_policy, patch_plan]` |
| Manifest | `["rhel-manager/bundle-manifest/v1", key_id, signed_policy, bundle_manifest]` |

`KeyPolicy::signing_bytes` and `Document::signing_bytes` expose those exact bytes. Online signatures cover the root-signed policy including its generation, validity, active key IDs with roles, cumulative revocations and root signature. All sets and maps have a fixed order. Keys and digests sort by byte value, service units lexically, NEVRAs by (name, epoch as integer, version, release, arch). Changes sort by the declaration order of `ChangeKind` then NEVRA. Enum names use snake case. The versioned wire order is independent of RPM version comparison. The three complete documents in `tests/vectors` were produced with Python's cryptography/OpenSSL Ed25519 implementation. The conformance test reproduces each exact file with Rust. The fixtures are public test material.

## Key provisioning, rotation and recovery

1. Keep the root signing key offline. Give the controller a plan-only key. Provision a separate bundle-only key at the trusted export station. Issue a time-limited `KeyPolicy` with a positive generation, then sign it with the offline key. Transfer the current signed policy through the authenticated provisioning process.
2. Set `RHEL_CRYPTO_ROOT_PUBLIC_KEY` to 64 hex digits **at build time** and enable the `embedded-root` Cargo feature on the agent. A missing value fails that build. Call `Root::embedded()` during startup and propagate errors. The default library build also supports the offline signer and tests. Without an injected root, `embedded()` fails closed. The crate has no default production key.
3. At boot, `Root::restore` takes the current policy previously installed in protected storage. On first enrollment, provision a known-current checkpoint. A root signature alone cannot establish which of several authentic policy generations is newest. During normal operation, process an incoming policy only through `TrustedPolicy::update` against the last committed checkpoint. Install the result atomically under the same trust-state lock even when the accompanying document is rejected. An expired checkpoint can authenticate a fresh replacement.
4. For a cutover, issue a higher generation, add the new key with its role, remove the old key and add it to the cumulative revoked set. Reissue documents with the current policy. For a lost or compromised online key, deliver that update immediately. A revoke-all policy can be delivered by itself. An isolated host learns of a revocation when it receives the policy or its previous delegation expires.
5. For a planned root rollover, authenticate the replacement build and its new-root policy through the independent software release/provisioning channel. Preserve the revocation list and both replay journals. If the old root is lost or compromised, suspend acceptance and repeat that out-of-band provisioning from a trusted release environment. Verify the new root fingerprint independently before restoring service. The explicit root-replacement test exercises both trust directions and preserves the bundle sequence. Deployment signing, hardware key custody and fleet distribution require an operational rehearsal.

## Executor contract

`PatchPlan::sign` covers the plan ID, validity, snapshot, host, operation, precise RPM targets and changes, DNF transaction digest, restart policy, service allowlist and dry-run flag. Undo refers to an existing plan ID. The operation enum contains no general command or script. Decode the envelope once. Consume the same typed payload throughout verification and execution.

The integration must supply a locally authenticated host ID and an independently trusted snapshot ID. Call `verify_plan` before preparing the dry run. Pass the actual digest from DNF to `claim_plan` just before a real execution. Under the per-host lock, load the latest policy and journal, read the current time again, call `claim_plan`, and durably reserve the plan ID before changing the machine. A failed check leaves the supplied journal untouched. After a crash, use the execution journal to recover a reservation and prevent duplicate execution. A dry run only uses the verified plan and compares the digest. The caller enforces its dry-run and restart policies, refuses plain HTTP, checks privileges and package guards, enables only the approved snapshot and enforces vendor GPG checks.

## Import contract

Keep one bundle sequence and creation-time checkpoint across key changes for the trust domain. The first sequence is positive, later sequences must increase, and equal creation times are valid. The importer authenticates a `Signed<BundleManifest>` with `verify_bundle`. Stage immutable CAS objects and pass their actual bytes to `VerifiedManifest::verify_blob`. Reject unlisted objects. `finish` requires every listed digest to have been checked, then verifies the current policy, clock and latest cursor again. Persist its returned `BundleHistory` with the snapshot publication in one transaction. Use a lock or compare-and-swap that covers other importers and policy updates. No cryptographic check can recover a replay checkpoint rolled back alongside the local database.

An importing service must also validate vendor RPM GPG signatures, check dependency closure and record audit evidence. A digest check cannot supply those three results. A compromised controller can still sign plans with its delegated plan key. It cannot issue bundle delegations. Confining execution to an approved snapshot with valid RPM signatures also depends on the executor and importer enforcing these contracts (PR #7 external-changes review, PRIV-T03/T04 and OPS-11).

## Reproduction

Run from this directory in an EL container. The nested workspace allows crate-only builds.

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --release --locked
mkdir -p fuzz/corpus/wire
cp tests/vectors/*.json fuzz/corpus/wire/
cargo +nightly fuzz run wire fuzz/corpus/wire -- -runs=1000000 -max_len=8192
```

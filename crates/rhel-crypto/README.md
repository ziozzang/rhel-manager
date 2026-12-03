# Signed patch plans and offline bundles

This standalone Rust library provides signature, freshness and execution-claim checks for SPEC §§1.9, 4.4, 4.8–4.9 and ACCEPTANCE PATCH-02/03/05, AIR-02/13 and OPS-07. Runtime integration requirements are described below. Its input is bytes, a UTC clock value and locally provisioned trust state. Its outputs are authenticated data, proposed journal updates or a typed error. The library uses Ed25519 strict verification from ed25519-dalek and streaming SHA-256 for content-addressed blobs.

## Signed bytes, version 1

Transport uses compact UTF-8 JSON, without a BOM, whitespace or trailing newline. Every envelope and journal starts with integer `schema_version` equal to 1. Struct fields follow declaration order. IDs and RPM fields use the constrained ASCII alphabets in `model.rs`. Binary fields and map keys use lowercase, fixed-width hex. A key ID is its 32-byte Ed25519 public key. Times are unsigned Unix seconds and expiration is exclusive.

Use `encode` for transport and `decode_policy`, `decode_plan`, `decode_bundle` or `decode_exchange` at the receiving boundary. Decoders require the original input to equal its canonical re-encoding and reject unknown fields, duplicate entries, unsupported versions and documents over 4 MiB. This also prevents discrepancies between consumers that handle duplicate JSON keys differently.

The Ed25519 message is the canonical JSON encoding of one of these arrays.

| Signed item | Array in field order |
|---|---|
| Root delegation | `["rhel-manager/key-policy/v1", policy]` |
| Plan | `["rhel-manager/patch-plan/v1", key_id, signed_policy, patch_plan]` |
| Exchange cover | `["rhel-manager/exchange-cover/v1", key_id, signed_policy, exchange_cover]` |
| Manifest | `["rhel-manager/bundle-manifest/v1", key_id, signed_policy, bundle_manifest]` |

`KeyPolicy::signing_bytes` and `Document::signing_bytes` expose those exact bytes. Online signatures cover the root-signed policy including its generation, validity, active key IDs with roles, cumulative revocations and root signature. All sets and maps have a fixed order. Keys and digests sort by byte value, service units lexically, NEVRAs by (name, epoch as integer, version, release, arch). Changes sort by the declaration order of `ChangeKind` then NEVRA. Enum names use snake case. The versioned wire order is independent of RPM version comparison. The three complete documents in `tests/vectors` were produced with Python's cryptography/OpenSSL Ed25519 implementation. The conformance test reproduces each exact file with Rust. The fixtures are public test material. The generator `tests/vectors/gen.py` independently encodes each message, signs and verifies it with OpenSSL, and saves the signed bytes in the matching hex file. Reference environment: UBI 9, python3-cryptography 36.0.1 with OpenSSL 3.5.9. Run with `--check` to compare all six files without rewriting them. RFC 8032 §7.1 test 1 fixes the primitive's expected public key and signature independently of these fixtures.

## Key provisioning, rotation and recovery

1. Keep the root signing key offline. Give the controller a plan-only key. Provision a separate bundle-only key at the trusted export station. Issue a time-limited `KeyPolicy` with a positive generation, then sign it with the offline key. Transfer the current signed policy through the authenticated provisioning process.
2. Set `RHEL_CRYPTO_ROOT_PUBLIC_KEY` to 64 hex digits **at build time** and enable the `embedded-root` Cargo feature on the agent. A missing value fails that build. A policy can span at most 90 days and a signed document at most seven days. Call `Root::embedded()` during startup and propagate errors. The default library build also supports the offline signer and tests. Without an injected root, `embedded()` fails closed. The crate has no default production key.
3. At boot, `Root::restore` takes the current policy previously installed in protected storage. On first enrollment, provision a known-current checkpoint. A root signature alone cannot establish which of several authentic policy generations is newest. During normal operation, process an incoming policy only through `TrustedPolicy::update` against the last committed checkpoint. Install the result atomically under the same trust-state lock even when the accompanying document is rejected. An expired checkpoint can authenticate a fresh replacement.
4. For a cutover, issue a higher generation, add the new key with its role, remove the old key and add it to the cumulative revoked set. Reissue documents with the current policy. For a lost or compromised online key, deliver that update immediately. A revoke-all policy can be delivered by itself. An isolated host learns of a revocation when it receives the policy or its previous delegation expires.
5. For a planned root rollover, authenticate the replacement build and its new-root policy through the independent software release/provisioning channel. Preserve the revocation list and both replay journals. If the old root is lost or compromised, suspend acceptance and repeat that out-of-band provisioning from a trusted release environment. Verify the new root fingerprint independently before restoring service. The explicit root-replacement test exercises both trust directions and preserves the bundle sequence. Deployment signing, hardware key custody and fleet distribution require an operational rehearsal.

## Executor contract

`PatchPlan::sign` covers the plan ID, validity, snapshot, host, operation, precise RPM targets and changes, DNF transaction digest, restart policy, service allowlist and dry-run flag. Undo refers to an existing plan ID. The operation enum contains no general command or script. Decode the envelope once. Consume the same typed payload throughout verification and execution.

The integration must supply a locally authenticated host ID and an independently trusted snapshot ID. Call `verify_plan` before preparing the dry run. Pass the actual digest from DNF to `claim_plan` just before a real execution. Under the per-host lock, load the latest policy and journal, read the current time again, call `claim_plan`, and durably reserve the plan ID before changing the machine. A failed check leaves the supplied journal untouched. After a crash, use the execution journal to recover a reservation and prevent duplicate execution. A dry run only uses the verified plan and compares the digest. Only `VerifiedPlan::plan` exposes the authenticated preview. An executor should require `ClaimedPlan` by value. A signed preview-only plan yields `Error::DryRunOnly` at claim time. After successful DNF completion, record `PlanHistory::mark_completed(claim)` under the same host lock and persist it. Undo requires a retained successful original transaction. The caller enforces restart policies, refuses plain HTTP, checks privileges and package guards, enables only the approved snapshot and enforces vendor GPG checks.

For both the observed and signed changes use `dnf_preflight_hash`. Each distinct transition is encoded as `kind<TAB>name-epoch:version-release.arch<LF>`, with lowercase wire kind, decimal epoch (including zero), and no spaces. Sort the complete ASCII rows bytewise, concatenate, and take SHA-256. Every explicit target must occur under its requested change kind. Dependency changes also enter the digest. The caller resolves the DNF transaction and enforces protected-package rules.

Persist with `encode` and reopen with `PlanHistory::restore` (4 MiB input ceiling). The journal holds up to 4,096 distinct claims per host. The standalone `PlanHistory` API supports `<created_at>@<unique-suffix>` IDs; the timestamp is canonical unsigned decimal and must equal the signed creation second. At capacity a successful newer claim replaces the oldest completed time-bound ID strictly below its creation second. The signed timestamp and journal cursor permanently reject its replay. Undo is available while the completion entry is retained. Existing opaque IDs and unfinished reservations stay protected. A full journal with no eligible entry returns `JournalFull`; never clear it to resume execution. Legacy journals without completion records reopen as reservations, and successful recovery requires local execution evidence. In the integrated service, control assigns `{campaign}-{index}` IDs. The executor verifies the signed target and keeps its own durable claim and completion journal for these IDs. Its ID grammar excludes `@`.

## Import contract

Keep one bundle sequence and creation-time checkpoint across key changes for the trust domain. The first sequence is positive, later sequences must increase, and equal creation times are valid. The importer authenticates a `Signed<BundleManifest>` with `verify_bundle`. Stage immutable CAS objects and pass their actual bytes to `VerifiedManifest::verify_blob`. The manifest maps each digest to its exact unsigned size in bytes. Older development manifests containing only a digest list require reissuance. Each object is limited to 8 GiB, each inventory to 32,768 objects and 1 TiB total. The reader consumes at most the signed length plus one byte; the caller must separately set transport deadlines for stalled I/O. Reject unlisted objects. `finish` requires every listed digest to have been checked, then verifies the current policy, clock and latest cursor again. Persist its returned `BundleHistory` with the snapshot publication in one transaction. Use a lock or compare-and-swap that covers other importers and policy updates. No cryptographic check can recover a replay checkpoint rolled back alongside the local database.

An importing service must also validate vendor RPM GPG signatures, check dependency closure and record audit evidence. A digest check cannot supply those three results. A compromised controller can still sign plans with its delegated plan key. It cannot issue bundle delegations. Confining execution to an approved snapshot with valid RPM signatures also depends on the executor and importer enforcing these contracts (PR #7 external-changes review, PRIV-T03/T04 and OPS-11).

## Reproduction

Run from this directory inside UBI 9, Rocky Linux 9 or UBI 8. The parent workspace currently uses explicit members. This crate uses the parent workspace lockfile. The fuzz harness uses a separate manifest. The crate-local check exercises that workspace, both root configurations, wire fixtures, formatting and lints.

```sh
sh tests/check-container.sh
# With a nightly toolchain on PATH, run the seeded ASan/libFuzzer smoke test.
sh tests/fuzz-smoke.sh 10000
```


## Exchange covers

The sender signs an `ExchangeCover` with a key delegated the `exchange` role and transports it alongside the original artifact. The exchange ID identifies one destination. The issuer, recipient, purpose, artifact format, sequence, byte length and SHA-256 digest are all signed. Source revisions, complete security databases, assessment results and patch repositories have distinct purposes.

At the receiver, pass the policy independently provisioned for the expected issuer, the local recipient, the expected purpose, the current Unix time in seconds and the immutable original object to `verify_exchange` on the envelope returned by `decode_exchange`. The returned exchange descriptor can be used in the control ledger. The original importer still verifies the inner signature, sequence and product-specific contents before publication. Provision the exchange policy separately so legacy importers can keep reading their existing policies and files.

To suspend issuance, stop the sender's cover-signing calls or withdraw its access to the dedicated private signing key. Keep the receiver's trust policy installed to check already-issued covers within their validity interval. Existing standalone signed artifacts can still enter the original importers.

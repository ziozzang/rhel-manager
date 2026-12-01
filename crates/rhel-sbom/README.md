# rhel-sbom

`encode` returns SPDX 2.3 or CycloneDX 1.6 JSON bytes for a single inventory.
The caller supplies the target identity, os-release ID and version, snapshot
time, document generation time, and a fresh UUID. The encoder reads no files,
starts no processes and makes no network requests. `encode_split` returns
documents keyed by host ID or immutable image digest. It combines runtime
observations and coverage gaps across instances of the same image. Conflicting
installed package sets require the collector to reconcile writable-layer changes.

Pass `package.has_explicit_epoch()` to `Rpm::new` for a Step 1 header. For older
inputs, use the original epoch tag when available. The encoder uses the source
RPM from the package unless the caller supplies an override. Supply the actual
rpmdb path, vendor, license, known CPEs,
runtime observations and any areas the collector could not read. List missing
areas and failure reasons in `coverage_gaps`. Package IDs use a sanitized
readable name and a SHA-256 hash of the canonical identity.

Scanner commands can flatten `Options` into their clap parser. The default is
`--purl-style syft`. Select `redhat` or `both` to use a known repository ID and,
when published, its vendor distribution qualifier. An unknown repository falls
back to the Syft URL. CycloneDX supports one primary purl and carries the second
as a property. `--no-runtime` suppresses package observations in both formats.
Versioned dependency edges identify a unique installed provider. Rich RPM
dependencies and ambiguous providers require solver input and produce no edge.

Run `cargo test --locked -p rhel-sbom` for the six-image, schema, graph, and
privacy contracts. Set `SBOM_TEST_OUTPUT_DIR` to an existing directory to keep
the twelve matrix documents for external consumers. Run
`python3 tests/oracle/check_grype.py <directory>` with Grype and a local
vulnerability database to repeat the finding-set comparison.

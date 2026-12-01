# Engineering specifications

[SPEC](SPEC.md) describes the architecture, constraints and implementation sequence.
[ACCEPTANCE](ACCEPTANCE.md) defines the release criteria and takes precedence when documents disagree.
[TEST_BASIS](TEST_BASIS.md) maps those criteria to upstream behavior, reference tools and measured data.
The Korean originals are authoritative. Step 1 covers version comparison, RPM database reader hardening, removal of built-in accounts and workspace checks.

## Reproducing Step 1

Run `cargo test --workspace` for the offline suite, including 103 upstream RPM examples, 100,000 order-law cases and UBI SQLite inventories. Raw image databases and the six-column RPM query that retains absent epochs live in `tests/fixtures/rpmdb`. UBI 8 supplies the Berkeley DB fixture for Step 2.

With Docker, Python 3 and the Rust x86_64 musl target installed, run `scripts/dev/check-versions.sh` for the C oracle. The UBI 9 image supplies the shared library. A checksum-pinned rpm-devel package supplies the matching headers. Run `scripts/dev/check-repo-order.sh MAJOR` for each UBI release, or pass an entitled RHEL image, BaseOS repo ID and AppStream repo ID after MAJOR. The script sorts all available rows from both repositories and compares the complete output with the image's RPM Python binding. Measurement commands and results are in [the benchmark record](../bench/RESULTS.md).

The workspace checks advisories, licenses and sources with `cargo deny check advisories licenses sources` and `cargo audit`. Run the native library bans from the scanner manifest as shown in the CI workflow. SQLite and Zstandard remain server dependencies.

## Dependency review for Q-10

- The RPM database reader uses the standard library. Proptest is a development dependency of rhel-core for the ordering properties.
- Workspace auditing flagged quick-xml 0.37 and bundled SQLite through libsqlite3-sys 0.30. The server tools now use quick-xml 0.41 and rusqlite 0.43 with libsqlite3-sys 0.40. The shared XML text helper uses an optional feature enabled by the server-side metadata tools.
- Jiff supplies UTC timestamps. Serde-saphyr reads the module YAML stream with its deserialization feature. These replace the unmaintained chrono and unsafe-libyaml dependencies. Both musl agent dependency graphs are checked separately.

# Verify cargo-auditable inventory (ART-06)

The corpus contains four builds of a three-package application, the original rhel-manager scanner with 24 packages, and a negative control. It covers local, registry, build-only and runtime dependencies, PIE, a shared library, stripped symbols and static musl linking. No fixture binary is executed during inspection.

Build the scanner, reference decoder and corpus from the repository root. The corpus builder needs an empty destination path, GNU objcopy, Rust with the x86-64 musl target and cargo-auditable 0.7.7. The reference workspace uses the `rustsec::binary_scanning::load_deps_from_binary` function used by cargo-audit 0.22.2, with auditable-info 0.10.0. Its lockfile and dependencies are separate from the agent.

```sh
cargo install --locked --version 0.7.7 cargo-auditable
rustup target add x86_64-unknown-linux-musl
cargo build -j 4 --locked -p rhel-scanner
cargo build -j 4 --locked --manifest-path tests/oracle/rust-artifact/oracle/Cargo.toml
tests/oracle/rust-artifact/build-corpus.sh ../rust-artifact-fixtures
docker run --rm --network none --read-only --cap-drop ALL \
  --user "$(id -u):$(id -g)" \
  -v "$(realpath ../rust-artifact-fixtures):/fixtures:ro" \
  -v "$PWD/target/debug/rhel-sec-scanner:/scanner:ro" \
  -v "$PWD/tests/oracle/rust-artifact/oracle/target/debug/rust-artifact-oracle:/oracle:ro" \
  -v "$PWD/tests/oracle/rust-artifact/compare.py:/compare.py:ro" \
  python@sha256:e48f59cdba69a3cbd9ed2cf0f348d90d45a8d350d98134cf1070bc106ee9ed90 \
  python /compare.py /scanner /oracle /fixtures
```

On 2026-12-01, using rustc 1.100.0 on x86-64 Linux, the five annotated files matched all 36 name/version entries, including multiplicity. Running cargo-audit 0.22.2 itself with `--no-fetch --stale --no-yanked bin` in an offline container reported 3, 3, 3, 3 and 24 dependencies respectively. The plain build produced `unknown`. The comparison checks repeat output. Read-only mounts and a read-only container root cover the explicit file inspection path for ART-08.

| TEST_BASIS §7 case | Check | Expected result |
|---|---|---|
| Rust executable and shared library | Compare sorted package coordinates with the complete reference list | Exact list including build-only entries |
| ELF with no audit section | Inspect the plain build | Unknown components |
| Bad zlib, JSON, dependency index, cycle or duplicate section | `cargo test -p rhel-artifact` | Typed error with the section or table offset |
| Expansion beyond 8 MiB | Valid zlib stream of 8 MiB + 1 inflated bytes | Limit error |
| Large unrelated section | Count bytes read from an ELF containing a 4 MiB payload | Less than 4 KiB read in this fixture |
| Malformed ELF tables and byte order | Truncated prefixes, generated 32/64-bit and little/big-endian objects, libFuzzer | No panic; unsupported or damaged metadata is reported |

The fixed external archive for this run is `rust-artifact-fixtures.tar.gz`, SHA-256 `9fbe25ec0b289beb0cb67f323b87edd2dcc2ae5fafa387e8fe69e4ae176a43b7`. To package the generated files in the same order, run the following from the corpus parent.

```sh
tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner \
  -czf rust-artifact-fixtures.tar.gz -C rust-artifact-fixtures .
```

| File | SHA-256 |
|---|---|
| pie | d241acb755c96cfdb277e182b875fc230b5f9f27147193cdd03540df06775024 |
| shared.so | 19762b34d362eeebbe14fabed16432afc174cbdb77702945a203ef7be219b54e |
| stripped | 49650784946b1332bec20038f7e3012c128b6674f1f7261dae404510cad685e9 |
| static | 428e22d754c0f2d85df524ea7d21dbccd1a1ced8effedb2bad6cad5538bb02d6 |
| baseline-scanner | d4ef2b1a443c70f260a735aec1d979bceda84d6ed1d04b2fd0bdd210984d3714 |
| plain | 3c9ebb35c8bd2b81956163fbfd75b7d07a8109fc07662f16ee17ae34f5590392 |

For Q-04, run `cargo +nightly fuzz run rust_metadata fuzz/seeds -- -runs=1000000` from `crates/rhel-artifact` with cargo-fuzz installed. The small seed wraps the fixture's real .dep-v0 payload in an ELF object to make section-aware mutation practical. The daily workflow runs the same target for ten minutes.

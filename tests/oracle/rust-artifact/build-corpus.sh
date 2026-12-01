#!/usr/bin/env bash
# Build a portable ART-06 test corpus outside the source tree.
set -euo pipefail
repo=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)
out=$(realpath -m "${1:?supply a new corpus directory}")
mkdir -- "$out"
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
cd "$work"
mkdir -p src
cat > Cargo.toml <<'TOML'
[package]
name = "rust-inventory-fixture"
version = "0.3.0"
edition = "2021"

[lib]
crate-type = ["cdylib", "rlib"]

[dependencies]
adler2 = "=2.0.1"

[build-dependencies]
itoa = "=1.0.19"
TOML
cat > build.rs <<'RS'
fn main() {
    println!("cargo:rustc-env=BUILD_NUMBER={}", itoa::Buffer::new().format(42));
}
RS
cat > src/lib.rs <<'RS'
pub fn checksum() -> u32 {
    adler2::adler32_slice(env!("BUILD_NUMBER").as_bytes())
}
RS
cat > src/main.rs <<'RS'
fn main() { println!("{}", rust_inventory_fixture::checksum()); }
RS
export CARGO_BUILD_JOBS=4
export RUSTFLAGS="--remap-path-prefix=$work=/rust-artifact-fixture"
cargo build --release
cp target/release/rust-inventory-fixture "$out/plain"
cargo auditable build --release --locked
cp target/release/rust-inventory-fixture "$out/pie"
cp target/release/librust_inventory_fixture.so "$out/shared.so"
objcopy --strip-all "$out/pie" "$out/stripped"
cargo auditable build --release --locked --target x86_64-unknown-linux-musl --bin rust-inventory-fixture
cp target/x86_64-unknown-linux-musl/release/rust-inventory-fixture "$out/static"
# Exercise a larger application graph using the exact scanner predating this port.
mkdir baseline
git -C "$repo" archive 890e649524d1ac403eaa27a4fd7fa7029d5872ee Cargo.toml Cargo.lock crates | tar -x -C baseline
(cd baseline && cargo auditable build --locked --release -p rhel-scanner)
cp baseline/target/release/rhel-sec-scanner "$out/baseline-scanner"
(cd "$out" && sha256sum pie shared.so stripped static plain baseline-scanner > SHA256SUMS)

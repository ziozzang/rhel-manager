# RPM mirror retention policies

The server calls `Policy::from_toml` or `Policy::from_yaml`, then
`resolve(&policy, &[Repository { id, primary }, …])`. Each source is an immutable,
checksum-verified local RPM-MD `primary.xml` or `primary.xml.gz`. One run covers
one target architecture plus `noarch`. The Rust library selects builds. A private
adapter invokes the distribution's libsolv RPM parser and transaction solver via
`/usr/bin/python3 -I` and `python3-solv` (Rocky 9 CRB). No RPM payload, package
installation, live repository, or host package database is used.

## Policy

[The CUDA example](examples/cuda.toml) retains versions of the NVIDIA `cuda`
metapackage. Rules match the actual RPM name and the caller-assigned repository ID
using case-sensitive shell globs. Rule IDs must be unique across the policy.

| `select` in an include or exclude rule | Builds that match |
|---|---|
| `{kind="all"}` | Every build in scope |
| `{kind="exact", evr="1:3.2-4"}` | RPM-equal epoch, version and release. An omitted epoch means 0. Omit the release to keep all releases of that epoch/version. |
| `{kind="prefix", series="12.9"}` | Numeric dotted series, including the bare version or a following dot, tilde or caret. `12.90` falls outside `12.9`. |
| `{kind="range", min="1:3", max="1:4"}` | Inclusive lower and exclusive upper EVR bound. Either bound can be omitted. |
| `{kind="latest-n", count=2}` | Highest two distinct EVRs per repository, name, and architecture. Equal-EVR artifacts tie. |
| `{kind="latest-in-series", series="13"}` | Highest EVR in that series for each repository, name, and architecture. |

1. Apply the architecture filter and the union of all `[[exclude]]` rules.
2. Rank the remaining candidates and union the `[[include]]` results. A name and
   repository covered by includes can supply only retained versions. Dependencies
   may pull any admissible version of an unmanaged package across all input repositories.
3. Solve a fresh transaction for each exact root artifact from an empty installed
   set. Different retained versions need not coexist in one installed system.
   Conflicts, obsoletes, versioned virtual provides, primary-listed files and RPM
   rich requirements participate. Set `weak_dependencies = true` to consider
   Recommends and Supplements in the DNF sense. Missing weak providers are optional.

## Consuming a plan

`Plan.selected` maps plan-local IDs to repository, name, EVR, arch, checksum,
relative location and matching rule IDs. A solved transaction lists its root and
the solver's decision for each member. Follow `Decision.parent` within that
transaction to trace providers. A solver choice with no single parent retains
its decision text and transaction root. Unresolved roots carry the solver's
problem descriptions and remain visible as requested roots. The union contains
dependencies from successful transactions only. An unmatched include is reported
in `unmatched_rules`. `Plan::is_complete()` measures closure for the supplied repository metadata. Validate the staged mirror with the target DNF module configuration before publication.

The caller validates the snapshot, resolves download locations against the repository
base and verifies package digests. Planning assumes the target RPM engine supports
the metadata's RPM features. For full file dependencies supply the authenticated filelists path to `resolve_with_metadata`. For a modular repository also supply the package checksums visible in the target DNF sack with its active module streams and defaults. The planner rejects a declared modular repository without this input. Hardware, package scripts, disk capacity and RPM signatures
require separate installation checks.

## Replaying the tests

From this crate on Rocky Linux 9 x86_64, use a Rust toolchain and the distribution
packages `dnf`, `python3-dnf`, `python3-rpm` and `python3-solv` (CRB). The
crate has a temporary local Cargo workspace and lockfile until integration.

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
out=$(mktemp -d)
MIRROR_ORACLE_OUT="$out" cargo test --locked
python3 tests/oracle.py "$out"
```

The oracle checks the primary digests, compares root sets with DNF repoquery,
and compares complete transaction sets with DNF's resolve-only API. It also builds
a second metadata-only repository containing just the successful plans' union and
resolves the same exact roots again. Run the oracle as a regular user in a
network-disabled container after dependencies are installed. No network access
is needed for the fixtures. See [measured results and snapshot sources](RESULT.md).

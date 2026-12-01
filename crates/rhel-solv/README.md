# rhel-solv

This server library computes an RPM upgrade preview from one host inventory and one immutable repository. The caller supplies the snapshot ID and authenticated metadata. Each call creates a private libsolv pool in memory. The API returns the DNF actions on both incoming and outgoing packages, or grouped dependency problems. It opens no RPM database and launches no package manager.

## Inputs and results

Call `preview(&host, &repo, upgrade, allow_erasing)`. The request is `Upgrade::Security`, `Upgrade::Package(name)` or `Upgrade::Exact(&nevra)`.

- `HostSnapshot` supplies the host ID, architecture, installed NEVRAs, active module contexts (including effective defaults and dependencies), resolved versionlocks and installonly package names. An optional installed RPM-MD catalog supplies provides, requires and files for installed versions outside the pinned repository. Without that catalog the repository must cover the installed versions. Ambiguous or missing installed metadata is an error.
- `RepositorySnapshot` carries the pinned ID, decompressed primary XML and optional filelists XML. Supply filelists for repositories with file dependencies outside the primary index. Feed normalized modulemd artifacts and updateinfo security package entries for the applicable platform and module collections. Missing updateinfo is an error on a security request. An empty security collection represents a known empty result.
- Active modular artifacts can shadow newer nonmodular RPMs by name or provide. Versionlocks filter both disallowed versions and packages that obsolete an allowed version. Explicit targets must match an installed name and architecture. The solver requests the best update, resolves transitive dependencies and permits erasures only when requested.
- `Preview` contains the host ID, snapshot ID, complete change set and `dnf_preflight_hash`. The hash is SHA-256 over byte-sorted UTF-8 records of the form `action<TAB>name-epoch:version-release.arch<LF>`. Include epoch zero, removals and the outgoing side of every replacement. `Error::Conflict` groups libsolv rule types and descriptions by underlying problem.
- Consumers must supply trustworthy host facts and verify the snapshot's manifest and content hashes. The execution boundary verifies the signed host plan and compares the host's actual DNF preflight before any system change. This library has no signing or execution entry point.

The tested profile is DNF 4 with a single pinned repository, best-candidate selection and ordinary weak dependencies. Resolve module defaults, contexts, versionlock patterns and advisory applicability at the snapshot boundary. The API reports an installonly change as an error because selecting retained kernels requires host-specific state. Multi-repository priorities, module hotfix repositories, DNF 5 and the complete release acceptance matrix need separate coverage.

## Build on the server

The crate has its own Cargo workspace. Build from this directory in the target server container. The native archives and headers must come from the same libsolv installation. Tests used upstream 0.7.24 with RPM-MD, rich dependencies, Expat and zlib. Supply maintained native libraries in production. Cargo does not fetch C source or read a live package repository during compilation.

```sh
cmake -S "$LIBSOLV_SOURCE" -B /tmp/rhm-solv-build \
  -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX=/opt/libsolv \
  -DCMAKE_INSTALL_LIBDIR=lib -DENABLE_STATIC=ON -DDISABLE_SHARED=ON \
  -DENABLE_RPMMD=ON -DENABLE_COMPLEX_DEPS=ON
cmake --build /tmp/rhm-solv-build --parallel 2
cmake --install /tmp/rhm-solv-build
export LIBSOLV_PREFIX=/opt/libsolv
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --release --locked
```

The build links libsolv and libsolvext statically. A fully static GNU/Linux test executable additionally needs position-independent static Expat, zlib and libc and `-C target-feature=+crt-static` for the target. The agent workspace has no dependency on this crate.

## Real DNF comparison

In a disposable x86-64 Rocky Linux 9 container, install `rpm-build`, `rpm-sign`, `gnupg2`, `createrepo_c` and `python3-pyyaml`. Use a new directory on the container filesystem for each run.

```sh
python3 tests/oracle/rocky.py /tmp/rhm-oracle
RHM_DNF_ORACLE=/tmp/rhm-oracle cargo test --release --locked --test rocky -- --ignored --nocapture
```

The fixture builds and signs 15 local RPMs, creates primary, filelists, modulemd and updateinfo, and seeds independent RPM databases. DNF reads only the local repository. A read-only DNF plugin records its resolved transaction before DNF declines confirmation. The harness checks the exit reason and installed package list, and computes a separate SHA-256 from the observed rows. The Rust test compares the full actions, exact NEVRAs and hash, and checks that the rejected conflict identifies the blocking package. All package-manager commands in this crate are confined to the test fixture.

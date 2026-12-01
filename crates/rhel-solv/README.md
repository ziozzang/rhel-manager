# rhel-solv

This server library computes an RPM upgrade preview from one host inventory and one immutable repository. The caller supplies the snapshot ID and authenticated metadata. Each call starts a private Linux worker with a libsolv pool in memory. The API returns the DNF actions on both incoming and outgoing packages, or grouped dependency problems. It opens no RPM database and launches no package manager.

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

Place the target archives `libsolvext.a`, `libsolv.a`, `libexpat.a` and `libz.a` under `$LIBSOLV_PREFIX/lib`. All four are linked statically. For x86-64 musl, build all four with the musl compiler, then run the following in the crate directory. With upstream libsolv 0.7.24 and musl implementations that expose GNU-style qsort_r, configure libsolv with `-DHAVE_QSORT_R=0` to use its bundled sort.

```sh
CC_x86_64_unknown_linux_musl=musl-gcc \
CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=musl-gcc \
cargo test --locked --release --target x86_64-unknown-linux-musl
```

Deploy the matching `rhel-solv-worker` executable next to the server executable, or supply its trusted absolute installation path to `preview_with_worker`. Deploy the library and worker from the same build. The musl regression checks the worker ELF for a program interpreter and shared-library dependencies.

## Resource limits

The server accepts at most 32 MiB per decompressed XML document, 64 MiB per encoded request and 100,000 combined host, module, lock and advisory entries. Each document is limited to 40,000 package records, 500,000 elements and 48 levels. Dependency names are limited to 2 KiB and 64 parentheses or whitespace characters combined. When catalogs are shared, the worker copies only installed records into its installed repository.

Each worker has a 768 MiB address-space limit, a 16 MiB stack limit and a 12-second CPU budget. The parent enforces a 15-second deadline on worker communication and completion, reaps the process and limits responses to 16 MiB. Lower inherited resource limits take precedence. A worker failure or timeout returns an error to the caller. Budget concurrent requests against the server's total memory.

## Real DNF comparison

The crate's default `cargo test` runs the Rocky comparison. It needs Docker with access to the Rocky 9 image and fixture build packages. To reuse observations from one run for several target builds:

```sh
oracle=$(mktemp -d)
sh tests/oracle/generate.sh "$oracle"
RHM_DNF_ORACLE="$oracle" cargo test --locked --release --test rocky -- --nocapture
```

The fixture signs local RPMs, verifies their signatures against the test key, enables repository GPG checking and seeds separate RPM databases. DNF reads the local pinned repository with `--assumeno`. The harness compares both sides of each transaction and its SHA-256, verifies conflict outcomes and checks the installed inventory after every command. Cases include security updates, filelists-only providers in a rich dependency, exact epoch-qualified multilib updates from separate installed metadata, module demodularization and virtual provides, erasures, replacements and version locks.

The preview protects a locked package even when its differently named replacement is independently allowed. Rocky 9 versionlock 4.3.0 explicitly exempts that replacement. The suite records this policy difference against the unmodified plugin and also tests the same protection with an explicit DNF exclusion.

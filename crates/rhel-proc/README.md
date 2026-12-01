# rhel-proc

This Linux library collects process and socket records from a procfs mount.
A process identity carries its PID and start time. Shared sockets retain every
observed holder, including holders in a different network namespace.

```rust
use rhel_proc::{collect, Redactor};
use std::path::Path;

let rules = Redactor::with_keys(["api-key"]);
let snapshot = collect(Path::new("/proc"), &rules)?;
let status = snapshot.exit_code();
let restarts = snapshot.restart_groups();
# Ok::<(), std::io::Error>(())
```

Read field coverage alongside empty values. Each area counts successes and
failed operations by reason. Records from disappearing PIDs are discarded.
Partial snapshots and collectors lacking the required capabilities (including UID 0) have status 3. Private collector
namespaces are flagged because they can hide host PIDs and cgroup paths.
Process inventory retains only the value-free flags `--debug`, `--verbose` and `--quiet`. The executable name comes from procfs.
Argv over 256 KiB or 8,192 arguments is omitted with a metadata failure.
Each maps, socket, mountinfo or stat stream has limits of 128 KiB per line,
16 MiB total and 131,072 rows. Oversized tables reduce field coverage. Procfs
inputs must be regular files. For an executable with a literal or kernel-added
` (deleted)` suffix, the collector checks file identity using metadata.

The caller can use `Snapshot::attribute_packages` with its RPM file catalog,
choosing the catalog using the process's container ID and mount namespace.
`Snapshot::apply_port_bindings` accepts port bindings from the runtime adapter
for a known network namespace. An unknown publication state is `None`. A
verified unpublished endpoint has an empty set. For a wildcard IPv6 socket,
`apply_port_bindings_with_v6only` accepts the runtime's observed socket option
to resolve an IPv4 publication. Restart groups carry the
container ID and system manager unit. PID 1 ownership alone does not establish
an activation socket's unit name.

Run `cargo test -p rhel-proc` for the synthetic trees. The Docker integration
script `tools/run-oracle.sh` compares live records with ss, systemctl, rpm
and dnf and checks real non-root permissions. It starts an isolated systemd
with a private, writable cgroup namespace and an anonymous library volume.
The benchmark results and kernel measurements are in [bench/RESULTS.md](bench/RESULTS.md).

# Process collection measurements

Supplement to TEST_BASIS 3.2-6, 3.2-10 and 4-3, measured on 2026-12-01.
Rocky Linux 9 userspace in Docker shared kernel 6.12.113+deb13-amd64.

* The same executable named `live (deleted)` had one link while present and
  zero after unlink. The proc link then ended in `live (deleted) (deleted)`.
  Confirm the suffix with the executable inode's link count. Reproduce with
  `tools/probe-exe.sh` inside the test image.
* PID 1 held a descriptor for the inode listed in /proc/net/unix for
  /run/dbus/system_bus_socket. The descriptor reported only the inode.
  systemctl list-sockets associated the listening endpoint with dbus.socket.
  An inode alone does not identify an activation unit. Reproduce with
  `tools/probe-systemd.sh` inside the running systemd test container.
* From the private cgroup namespace PID 1 showed /init.scope. From the host
  the same process showed /system.slice/docker-<64 hex digits>.scope/init.scope.
  The collector needs the host cgroup view for reliable container attribution.

### Vendor-compatible kernel check

On 2026-12-01, probe-kernels.sh booted each published x86_64 Rocky kernel
in a diskless QEMU guest. One running executable had the literal suffix
before unlink and the doubled suffix after unlink in the Docker probe.
The VM probe independently checked link counts through /proc/PID/exe.

| Kernel booted | Links while named | Links after unlink |
|---|---:|---:|
| 4.18.0-553.el8_10.x86_64 | 1 | 0 |
| 5.14.0-741.22.1.el9_9.x86_64 | 1 | 0 |
| 6.12.0-264.16.1.el10_3.x86_64 | 1 | 0 |

### Collection benchmarks

Release musl x86_64 build, base commit 890e649 with this change, 2026-12-01.
The timed region includes PID enumeration, argv, maps, descriptors and all
socket tables. CPU is the collector's CPU time divided by elapsed wall time.
Peak RSS comes from VmHWM in the measured collector. Values are single runs.

| Workload | PIDs | Wall time | One CPU | Peak RSS (KiB) |
|---|---:|---:|---:|---:|
| Isolated live tasks | 300 | 0.217 s | 47.6% | 820 |
| Isolated live tasks | 5,000 | 2.288 s | 47.6% | 3,152 |
| Synthetic files including a 50,000-line maps file | 300 | 0.126 s | 47.6% | 980 |
| Synthetic files including a 50,000-line maps file | 5,000 | 1.745 s | 47.6% | 5,652 |

The live container had a four-CPU quota and a 2 GiB memory limit. Its idle
tasks have small address spaces. The synthetic workload has 40 mappings per
ordinary process and repeated mappings in its largest process. The full
acceptance reference host includes 30 containers and 60 listeners and is a
separate benchmark. Run tools/benchmark-live.sh and tools/benchmark.py with
the path to the static proc-oracle release example to repeat these measurements.

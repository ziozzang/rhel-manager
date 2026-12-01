# Linux/amd64 container oracles

Regenerate from the repository root with Bash, Docker and Python 3. The scripts
use the local Docker daemon (or passwordless sudo for Docker). No container
mounts a host RPM database. Digest pins in `images.lock` select the exact base
images and Syft 1.38.0. Rocky 9 uses the Rocky project's Quay repository.

    for image in ubi8 ubi9 ubi10 rockylinux8 rockylinux9 almalinux9; do
        tests/oracle/capture.sh "$image" || exit 1
    done
    tests/oracle/wal.sh
    python3 -m unittest discover -s tests/oracle -v

Only regeneration needs Docker and the RPM and Syft tools. The unit checks use
the Python standard library and read the committed files directly. Rust
consumers can read the same raw bytes without unpacking. SQLite replay uses
temporary writable copies. The BDB input is the original primary Packages file.

* RPMDB-T01 / RPMDB-13. Each directory contains the primary RPM database, any
  original SQLite WAL, and a sorted `rpm -qa --qf` inventory. Columns in
  packages.txt are name, normalized epoch, version, release, arch and source RPM.
* RPMDB-07 / RPMDB-15. tags.txt adds raw epoch, license, vendor, install time,
  RSA and DSA signatures (including key ID) and modularity label. RPM's
  literal `(none)` denotes an absent tag.
* RPMDB-06. owners.jsonl contains one [path, owner coordinates] pair per path.
  Query the 4,999 lowest SHA-256-ranked existing RPM paths plus a known unowned
  probe file with the image's own `rpm -qf`. Preserve multiple owners.
* PROC. ss.txt is raw `ss -lntupH` output for two loopback listeners in a
  network-isolated container. A pinned UBI 9 observer joins its PID and network
  namespaces, so minimal images do not need extra packages installed.
* SBOM-04. capture.sh saves the same pristine image to a Docker archive and
  runs `syft docker-archive:/image.tar -o spdx-json`. Full outputs are in
  tests/golden. Use RPM purls for comparisons. Creation times and document
  identifiers can vary between runs. For the monthly Syft review, scan the
  same digest matrix with the candidate release and record package/purl changes
  in an issue before refreshing the pin.

## SQLite recovery fixtures

Pair `ubi9/wal/rpmdb.sqlite` with a single `Txx.wal` renamed
`rpmdb.sqlite-wal` in a temporary directory. expected.json maps each variant
to an independently queried full RPM inventory. WAL salts and installation
times vary on regeneration.

| Case | Snapshot | Expected inventory |
|---|---|---|
| RPMDB-T02 | Reader holds a snapshot across a signed offline dnf install of info | After |
| RPMDB-T03 | Valid install WAL followed by the removal transaction's frames with different salts | After |
| RPMDB-T04 | Install WAL missing its last commit frame | Before |
| RPMDB-T05 | One byte changed in the last commit frame's page | Before |
| RPMDB-T06 | Empty WAL from a TRUNCATE checkpoint before installation | Before |

The signed UBI package in rpms/ was obtained on the pinned UBI 9 image with
`dnf -y --setopt=install_weak_deps=False install --downloadonly --downloaddir=/tmp/rpms info`.
wal.py verifies its SHA-256 and enables DNF's local signature check. The main
database stays byte-identical across the install. wal.py verifies every recovered
package set with RPM; the offline tests check SQLite integrity and row counts.

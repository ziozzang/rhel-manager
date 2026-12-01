# Proposed Debian acceptance criteria and test basis

Companion to the [backend design](debian-backend.md). Part I is a candidate section for ACCEPTANCE v1.1. Part II is a candidate section for TEST_BASIS v1.0. These are proposed release gates. The measurements below used distribution tools on fixtures. Product parity requires running the implementation against the same inputs.

## Part I · Acceptance draft

Use the existing M (required), S (target with documented exception), D (differential), T (automated), F (fuzz), R (review) and O (operational rehearsal) grades. Put the exact ID in each eventual test name or comment. Start the proposed qualification matrix with Debian 12/bookworm, 13/trixie, Ubuntu 22.04/jammy and 24.04/noble. Pin linux/amd64 images and use disposable systemd VMs for host state and transactions. Build and unit-test arm64, add native arm64/foreign i386 multiarch fixtures, plus architecture-independent packages. Qualify other suites explicitly. Snapshot images, status/info files, feeds, apt indices, preference files and binary hashes together. Never use the live host as a patch target.

| ID | Grade / check | Input and oracle | Pass condition |
|---|---|---|---|
| DEBVER-01 | M · D | Compare valid raw versions with `dpkg --compare-versions` for lt, eq, gt on every suite. Fixed corpus covers epoch absent/zero/nonzero, native releases, last-hyphen split, revision absent/zero, tilde chains, punctuation, ASCII case, 40+ digit runs, leading zeros, binNMU, backports and Ubuntu revisions. | Exactly one relation true. Sign matches in both operand orders on every pair. Raw input survives encode/decode. |
| DEBVER-02 | M · D,T | Version corpus from pinned Packages indices, grouped by suite/source and binary/arch. Compare adjacent sorted classes and a seeded proposed sample of 50,000 valid mixed pairs with dpkg. Add symmetry, equality and transitivity properties. | Zero ordering or equality-class differences. Record all inputs, seed, sample size and oracle version. Equivalent raw spellings stay distinguishable in inventory. |
| DEBVER-03 | M · T,F | Empty fields, invalid epoch, embedded whitespace, missing upstream or empty revision, size limits, arbitrary bytes and a foreign version tag. Use `dpkg --validate-version` diagnostics to label invalid fixtures. | Typed invalid/unsupported result. No comparison across ecosystems, panic, integer wrap or unbounded allocation. Keep dpkg's compatibility warnings separate from the strict accepted input domain. |
| DPKG-01 | M · D | Pinned status files and constructed stanzas covering each status token, held-installed, residual config, multiarch, `all`, implicit Source, bare Source and source-with-version. Oracle Q below. | Exact installed set of (binary, arch, raw binary version, effective source, effective source version). Raw statuses agree for emitted observations. No accidental coalescing of architectures. |
| DPKG-02 | M · D | Compare `.list` entries against Q's per-package list and search commands. Seed 5,000 paths across the matrix including shared directories, unowned paths, spaces, symlinks, merged-/usr, arch-qualified names and diversions. | All comparable owner sets equal, including empty and multiple owners. Disclose diversion roles and alias resolution. Missing evidence yields unknown for negative lookup. Persist denominator, non-comparable cases and reasons. |
| DPKG-03 | M · T,F | Folded fields, final stanza without trailing blank line, duplicate required fields, truncated status, missing/unreadable list, dangling/escaping links, non-regular input and over-limit stream. | Valid records survive with per-area coverage, bounded resource use and typed diagnostics. No panic or host-root escape. Unknown ownership cannot label an executable unmanaged. |
| DPKG-04 | M · T | Scan one read-only copy as root and unprivileged user. In a disposable VM scan across a dpkg update, rename and pending journal fragments. Fingerprint input paths before/after idle scans. | Same installed packages when readable, no writes/lock creation, and every concurrent result equals a coherent before/after generation or carries partial coverage. |
| DPKG-05 | M · D,T | Same status+os-release tree in a host fixture and container fixture through both product entry points, compare with `dpkg-db-cataloger` using oracle S. Include explicit epoch, plus/tilde, multiarch and different source version. | Zero missing installed identities on the agreed projection. Exact name/version/arch and parsed deb purls, evidence for every extra or state-filter difference. SPDX and CDX schema-valid. Coverage travels with the document. |
| DPKG-06 | S · D | Scan fixed distroless `status.d` fragments with Syft and the product, including aliases, duplicates and missing info files. Compare the final layered root with its running equivalent. | Document precedence with an actual pinned golden. Identical supported package identities after deduplication. Incomplete ownership is visible. |
| DEBSEC-01 | M · D | Debian source/CVE/suite snapshot vs debsecan with the same status and corresponding native data. Run at versions below/equal/above each real fix, plus binNMU and backports. | Exact applicable (suite, binary, arch, CVE) verdicts on the specified comparable projection. Zero missed comparable affected cases or backport false positives. Classify differences in feed coverage, obsolete packages and candidate availability individually. |
| DEBSEC-02 | M · D | Ubuntu per-series CVE and USN OVAL with OpenSCAP, UCT source records and notices. Include released, needed, deferred, ignored, DNE, pending, ESM-only, wrong series and a USN covering several binaries/CVEs. | Same truth value on every supported evaluable definition. Every joined finding cites correct series, source/binary basis, fixed version and advisory when available. Separate unknown/unsupported predicates. No cross-distro matches. |
| DEBSEC-03 | M · T,D | Replay a pinned feed generation including amendments, deletions, conflicting evidence, no-dsa, not-affected sentinel, no fixed version and missing series. Compare full rebuild to incremental normalized records. | Identical records and verdicts. Every finding retains producer, snapshot hash, state and rationale. Unsupported, stale and unfixed cases cannot yield a fabricated patch. |
| DEBSEC-04 | M · D | Same installed root and signed APT snapshot, dependency policy and explicitly pinned targets on server and executor. Oracle A. Include holds, pins, arch-qualified upgrades, `all`, new dependencies, removals, alternatives, downgrade, ESM eligibility, no candidate and no-op. | Whole canonical transition sets equal for accepted plans. A one-tuple drift, undecodable output or changed host baseline rejects execution. Matching simulations alone do not qualify apply. |
| DEBSEC-05 | M · T,O | Step 6 disposable VM. Signed plan, actual APT lock contention, changed snapshot between simulation/apply, unsigned/replayed plan, interrupted dpkg configuration, success and snapshot recovery. | Unauthorized, partial or drifted operations cannot execute unexpected changes. Reread dpkg status verifies exact applied versions and configuration, report recovery outcome and duplicate job result. Read-only deployments expose execution as unavailable. |

DEBVER belongs in Step 1, DPKG-01–04 in Step 2, DPKG-05 in Step 3 and DPKG-06 in Step 7. DEBSEC-01–03 need Step 4 schema/API, Step 5 ingestion and Step 6 matching. DEBSEC-04–05 gate the Step 6 executor. Debian metadata support can be advertised per qualified release and capability once its corresponding read-only gates pass.

## Part II · Oracle procedures and basis

Run commands inside the pinned container/VM or its dedicated fixture root. Export `LC_ALL=C`, disable the network during comparison, capture stdout, stderr and exit status, and keep raw bytes before normalization. Inputs, tool version, command, parser version and SHA-256 go into the evidence manifest. An oracle error, unsupported release or empty dataset in a required positive cell is an incomplete run.

| Oracle | Reproduction and normalization | Basis |
|---|---|---|
| V · dpkg ordering | Run `dpkg --compare-versions "$a" "$op" "$b"` once per operator. Exit 0 is true, 1 false, 2 an error. Use only validated, nonempty versions for equivalence. Reproduce a disagreement with the original operands and suite. | [S] [Debian Policy version grammar and comparison](https://www.debian.org/doc/debian-policy/ch-controlfields.html#version) and [dpkg exit statuses](https://manpages.debian.org/bookworm/dpkg/dpkg.1.en.html). |
| Q · installed database | Run the query below against a copy of the administration directory. Project rows whose actual state is installed, retaining the other states for their own checks. For each exact binary identity use `dpkg-query --admindir="$adm" -L "$binary"`. For sampled literal paths in the corresponding root run `dpkg-query -S "$path"`. Account for its pattern syntax, diversion messages, multi-owner lines and unowned exit status. Keep all owners, resolve paths in the fixture root, report lexical and resolved comparisons separately. | [S] [dpkg-query manual](https://manpages.debian.org/bookworm/dpkg/dpkg-query.1.en.html). |
| S · Debian SBOM | Scan exactly the same root with `syft dir:"$root" --override-default-catalogers dpkg-db-cataloger -o syft-json` and `-o spdx-json`. Project installed deb components using dpkg status, retain Syft-only observations in the diff. Decode purls once, normalize qualifier names/order with a purl library, compare values. | [U] [Syft parser](https://github.com/anchore/syft/blob/83a542e/syft/pkg/cataloger/debian/parse_dpkg_db.go), [purl mapper](https://github.com/anchore/syft/blob/83a542e/syft/pkg/cataloger/debian/package.go), [S] [deb type definition](https://github.com/package-url/purl-spec/blob/main/types/deb-definition.json). |
| D · Debian applicability | Serve the suite-specific debsecan-native data locally from the same upstream cut as the JSON capture. Run `debsecan --suite "$codename" --source "$native_url" --status "$status" --format detail` and repeat with `--only-fixed`. Join reported binary names back to arch-qualified installed rows. Use single-arch subfixtures if name-only results are ambiguous. Record obsolete and arch-build-lag cases separately. | [S] [debsecan manual](https://manpages.debian.org/bookworm/debsecan/debsecan.1.en.html) and [Debian tracker](https://security-team.debian.org/security_tracker.html). |
| U · Ubuntu applicability | In an exact disposable root run `oscap oval eval --results results.xml definitions.xml` separately for the suite's CVE and USN files. Extract definition ID and true/false/unknown/error, then map references and package tests to installed binaries. Compare vulnerability truth and patch applicability in separate projections. Keep tracker commit and USN revision alongside the XML digest. | [S] [Canonical OVAL](https://ubuntu.com/security/oval) and [Ubuntu CVE tracker](https://documentation.ubuntu.com/security/security-updates/). |
| A · APT closure | In the disposable root with frozen lists/sources, preferences and package status, run `apt-cache policy "$binary"` and `apt-get -s install "$binary=$target"`. Collect exit code, Inst/Remv/Conf and rejected requests. Resolve old versions and unambiguous arch from the same root, serialize sorted action tuples, and compare action-for-action. A failed solve differs from a successful empty transaction. | [S] [apt-get simulation](https://manpages.debian.org/bookworm/apt/apt-get.8.en.html). |

```sh
dpkg-query --admindir="$adm" -W \
  -f='${Package}\t${Architecture}\t${Version}\t${source:Package}\t${source:Version}\t${Status}\n'
```

### Measurements on 2026-12-01

Read-only linux/amd64 containers used no network and no host package database. The Syft fixture contained only the dereferenced `etc/os-release` and `var/lib/dpkg/status` from each image. Syft 1.38.0 (`a033ae5`, image digest `sha256:825cad3a952c87676a6d07e9a3bb05ac9c401d598360070e970aa46d54c1727e`) is the measured binary. The [U] source revision above is the separate revision inspected by TEST_BASIS v1.0.

| Measured input (OCI digest) | dpkg-query / -S / apt simulation | Syft deb components and an observed purl |
|---|---|---|
| Debian trixie-slim · `sha256:a72b4433de1cf7d6bae0c4cee74d0547f58601a643b3375f070c51600d63b6b2` | dpkg / amd64 / 1.22.22, same source and version, install ok installed. Owner of /usr/bin/dpkg is dpkg. Simulating its exact installed version produced 0 upgraded, installed or removed. | 78 · `pkg:deb/debian/libc6@2.41-12%2Bdeb13u4?arch=amd64&distro=debian-13&upstream=glibc` |
| Ubuntu 24.04 · `sha256:73b999393d07f2bf65a40373778a44dc9a6d54ad7718d29247d8ff9413c4d6a8` | dpkg / amd64 / 1.22.6ubuntu6.6, same source and version, install ok installed. Same owner and empty transaction. | 92 · `pkg:deb/ubuntu/libc6@2.39-0ubuntu8.9?arch=amd64&distro=ubuntu-24.04&upstream=glibc` |

These are fixture observations, including the literal serialized qualifier order, not performance targets. To reproduce the version measurements inside each image, run the following probe. All seven relations returned zero on both.

```sh
set -e
while read -r left op right; do
    dpkg --compare-versions "$left" "$op" "$right"
done <<'PAIRS'
1.0 eq 1.0-0
0:1.02 eq 1.2
1.0~~ lt 1.0~
1.0~rc1 lt 1.0
1.0a lt 1.0+
1.0-1+b1 gt 1.0-1
1:1.0 gt 9.9
PAIRS
```

### Debian feed observations

The public Debian JSON capture on the same date contained 95,428,704 bytes (SHA-256 `f5d1746c042a6f2c2416bbe92f111804a3ab78ba88e28dc078515f9eb2b5795b`). To repeat the projection from the archived response, run:

```sh
jq '.glibc | {real_fix: .["CVE-1999-0199"].releases.bookworm,
              sentinel: .["CVE-2005-0403"].releases.bookworm,
              no_fix: .["CVE-2010-4756"].releases.bookworm}' tracker.json
```

The three release records yielded `resolved / "2.2-1"`, `resolved / "0"` and `open / absent fixed_version` respectively. The second CVE's underlying Debian annotation explicitly marks glibc unaffected. For this record zero is a sentinel, so a fixed-version comparison would answer the wrong question. Preserve the source annotation when projecting more sentinel records. This probe establishes the input shapes and one annotation, without scoring the product or debsecan. [Tracker JSON](https://security-tracker.debian.org/tracker/data/json) · [Upstream glibc annotation](https://security-tracker.debian.org/tracker/CVE-2005-0403)

### Open measurements before writing expectations

[C] On main `890e649`, `InstalledPackage::evr` constructs RPM-style strings and the SQL matcher uses NEVRA, CPE and Red Hat advisory keys. The independent Debian oracles above cover the paths these representations cannot express.

| [V] | First measurement on disposable inputs | Evidence required to promote |
|---|---|---|
| DPKG-02/04/06 | Capture `-L/-S`, diversion and merged-/usr lookups, concurrent dpkg journal/rename observations and Syft results on multiarch/status.d roots. | Pin raw lists, status fragments, capture generation and independent results. Specify ambiguity and precedence per fixture. |
| DPKG-03 | Measure line, stanza and file-list sizes and peak memory on the full matrix, including large installed sets. | Record environment, distributions and chosen bounds using TEST_BASIS §9 before enforcing numerical limits. |
| DEBSEC-01/02/03 | Capture actual tracker status/sentinel → vendor evidence examples, debsecan's native data aligned to the JSON, Ubuntu CVE/USN definition pairs and ESM scope. | Record a minimal redistributable sample per state, suite, content hashes and observed joins. Extend the measured glibc sentinel to each applicable status combination before programming a general rule. |
| DEBSEC-04/05 | Exercise apt versions in the matrix on real multiarch changes, holds, config-only actions, removal and concurrent lock acquisition. Capture simulations, pre-dpkg hook visibility and post-state. | Establish which actions can be verified under lock, with an observed refusal case. Unsupported transactions remain disabled. The no-op measurement covers only the empty closure. |
| DPKG-05 | Expand Syft goldens to explicit source-version, epoch, missing os-release, partial states and arm64. | Decide any literal-string expectation from pinned output and record each intentional difference. |

Add measurement scripts and fixture hashes at the implementing step, update TEST_BASIS and the acceptance draft with observed values first, then add ID-tagged product tests. Existing RHEL [V] values and release thresholds are governed by their original documents.

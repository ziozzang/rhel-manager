# Release benchmark record

Q-16 and TEST_BASIS §9. No reference-host baseline has been measured yet.

The [2026-12-03 agent baseline](../RESULT.md) records a separate, single-CPU loopback run on two UBI images with [per-run samples](scan-baseline-2026-12-03.jsonl).

Run both commands on the same idle reference host, with the same input, privileges,
CPU allocation and warm cache. Use a release binary. Run GNU time on the host
where the measured process executes (measuring the Docker client measures the client).
Record the exact image digest or fixture hash, package count, CPU model, memory,
kernel, storage, build flags, commit and release. Retain the emitted JSON samples.

    python3 bench/sample.py --case RPMDB-09-reference -- rpm -qa > rpm.json
    python3 bench/sample.py --case RPMDB-09-reader --baseline previous-reader.json -- ./reader > reader.json

Replace the example reader with the actual product command. One warm-up precedes
seven runs. Wall time includes GNU time startup. Peak RSS is per GNU time, in KiB.
For the SBOM §6.4 protocol pass `--runs 5` and record separate default and
RPM-only cataloger runs. Use the median of each metric. Run longer workloads for sub-millisecond operations.
Populate one row per metric and attach the samples to the release notes.

| UTC date | Criterion | Environment and workload | Commit | Command | Metric and unit | Oracle | Candidate | Previous release | Change % | Limit and status | Samples |
|---|---|---|---|---|---|---:|---:|---:|---:|---|---|

Keep upstream limits fixed. For relative limits, measure the oracle first and
report the candidate/oracle ratio. For provisional upper limits, record the
stricter of the first measurement plus 20% and the provisional limit. Until
confirmed, flag provisional limits as warnings. Link confirmed rows from
ACCEPTANCE. Gate increases over 10% against the previous comparable release.

## Step 1 measurements

Measured on 2026-12-01 from the Step 1 changes to base 890e649, on x86_64 Linux with an AMD Ryzen 7 8745HS. The reference UBI image digests are in `tests/fixtures/rpmdb/ubi*/image.txt`.

| Criterion | Command | Result |
| --- | --- | --- |
| VER-02/03 | `scripts/dev/check-versions.sh` | UBI 9 rpm 4.16.1.3-43.el9_9. All 50,000 random and 200 distinct fixed pairs agreed. |
| VER-T01 | Compare the three columns of `rpmvercmp.tsv` against rpm-oracle | All 103 upstream expectations agreed, including the 12 disabled examples. |
| VER-05 | `cargo test -p rhel-core --test versions segment_order_axioms` | 100,000 triples. Reflexivity, antisymmetry and transitivity passed. |
| VER-06 | `cargo bench -p rhel-core --bench rpmver` | Rust 1.100.0, optimized build, median of 51 comparisons of alternating alphabetic and numeric segments with a final difference. For 4, 16 and 64 KiB per string the medians were 41.206, 156.761 and 885.814 µs. The comparator borrows slices throughout. |
| VER branch probe | `scripts/dev/measure-branches.sh` | Nightly 1.102.0 (9c5648833) with llvm-tools-preview, seed 0x52504D. The tokenizer and comparator reached all 18 instrumented branch outcomes at random pair 7,474. |
| VER-T11 | `scripts/dev/check-repo-order.sh 8`, then 9 and 10 | Public UBI BaseOS + AppStream produced 2,817, 2,067 and 1,635 rows respectively. All three sorted outputs agreed with librpm. VER-04 on the full subscription repositories remains open. |
| RPMDB-13/15 | `cargo test -p rhel-rpmdb` | UBI 9 and 10 returned all 188 and 176 rows respectively with identical six-column values and zero damaged headers. UBI 8 supplied a 185-row oracle and Hash v9 database. |

All ordinary Rust tests read fixtures locally. Only the development oracle and fixture regeneration require containers.

## Integration measurement, 2026-12-01

`python3 bench/compare-rpmver.py <base-commit>` compiles the base and candidate RPM comparators with the same Rust compiler and times both against the candidate harness on the same host. It alternates their order in seven runs and fails when the median paired ratio exceeds 1.10, or when the candidate exceeds 1 ms on 64 KiB inputs. On the integration host the 64 KiB median was 32.6 µs against 1,012.9 µs on base `30db45b`. This workload has a long common prefix. Release-wide measurements on the reference host are tracked separately above.

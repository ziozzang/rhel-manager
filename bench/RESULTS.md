# Release benchmark record

Q-16 and TEST_BASIS §9. No reference-host baseline has been measured yet.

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

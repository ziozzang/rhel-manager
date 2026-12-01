The UBI 9 inventory was read before installing test tools, from image
sha256:d23de56b875028e6e557a45a635792feecae22f74fe7794dba41198cae0cc16b.
The original 188-row rpm inventory has SHA-256
b40cf560771c5781aec48dfb42ecf6319b34e8d88bd31249c2b4268b5f4a63eb.

ubi9.tsv has CVE, package, product CPE, installed binary NEVRA, CSAF status,
fixed binary NEVRA and reference verdict. The reference was produced using
librpm and the Red Hat VEX product relationships on 2026-12-01. Two curl
packages each have two applicable errata. The 22 rows represent 16 distinct
(CVE, installed package, CPE) decisions. No private host inventory is included.

Red Hat publishes the documents at
https://security.access.redhat.com/data/csaf/v2/vex/YYYY/cve-YYYY-NNNN.json.
The originals used for this extract have these SHA-256 digests.

    fd4dcf9d91a2329b54876d8c701df7602a6d76d9104d539bdafae3a2e8f5a98f  cve-2022-3602.json
    80553b1c4e954d02c2fa110ee1690c891994a347ee7bca29fc34385f8ff8e70e  cve-2022-3786.json
    ca271f54dfa32b1246ccbcd7793c83e03ffe43c5c82189e3fdea06dc358770a3  cve-2023-0464.json
    01f6d5c9e236a9ed8235787905dccdaef5ba8233db09b06e76a409f9a6264189  cve-2023-38545.json
    89c6dbb15f7a33b8b071543011419c1c2980529ea9a387e8d46bd7e1786fbe66  cve-2023-4911.json
    7c9f3c4c3185c6342fd70d9f02e288d925191107a188ddfce5ffea0120414131  cve-2024-3094.json

The compressed files are the six complete Red Hat JSON documents listed above.
The offline test resolves CSAF product relationships and compares the resulting
product assertions with the TSV. Four vulnerable inventory entries come from
two runs for CVE-2023-38545:

* An unmodified Red Hat UBI 9.1 image, digest
  sha256:49124e4acd09c98927882760476d617a85f155cb45759aea56b2ab020563c4b8,
  contains curl-minimal and libcurl-minimal release 19.el9_1.2.
* A disposable UBI 9.9 container was downgraded to the Rocky Linux 9.0 rebuilds
  of the same two packages (release 14.el9_0.5). These are signed Rocky binaries.
  The original UBI image digest is listed above. Obtain both packages from
  https://dl.rockylinux.org/vault/rocky/9.0/BaseOS/x86_64/os/Packages/
  under c/ and l/ and verify their Rocky signatures and SHA-256 before using
  rpm --oldpackage -U with both files in the disposable container.

      0d8f11adfc30b3ca918d6722a31962d7c503b92fc4429df151a36d526f5212bc  curl-minimal-7.76.1-14.el9_0.5.x86_64.rpm
      b1654e09a30425738ff7e030245119803ae6d1be283ba216ee2ed5543fe2412a  libcurl-minimal-7.76.1-14.el9_0.5.x86_64.rpm

Default tests read the committed fixtures offline. In a disposable vulnerable
image, run the reference test binary with
`--ignored --exact installed_ubi9_packages_are_vulnerable` to query both
installed packages with rpm -q. Run `--ignored --exact system_librpm` on
UBI 9, Rocky Linux 9 and UBI 8 with Python RPM bindings for rpm.labelCompare.
Only preparing a downgraded test image requires package installation privileges.

The branch-specific case uses the actual curl-minimal binary named by Red Hat
in RHSA-2023:5763 (9.2 EUS) in the CVE-2023-38545 fixture. The same CPE also
has a higher 9.3 fix. The test checks the erratum's product relationship and
the verdict for the exact 9.2 fix. This checks one backport, not all release schemes.

first_scores.tsv contains sampled base vectors from the FIRST 3.0 and 3.1
JavaScript calculators. Download cvsscalc30.js and cvsscalc31.js from
https://www.first.org/cvss/calculator/ and run
`node first_scores.js cvsscalc30.js cvsscalc31.js | diff - first_scores.tsv`.

ecosystem.tsv is produced by ecosystem_oracles.py using Cargo's offline
dependency resolver, npm's node-semver, the Go toolchain's vendored x/mod,
Python packaging.version and Apache Maven's ComparableVersion. To check for
drift, run `python3 ecosystem_oracles.py --check` on a host with cargo, npm,
node, go, java, javac and Python packaging. Set MAVEN_ARTIFACT_JAR if the jar
is not installed at /usr/share/java/maven3-artifact.jar. Short Go versions
with +incompatible are an explicit input normalization for this API. The
native Go oracle uses the full three-component form when metadata is present.

The original 12 decisions remain fixed (11) or unaffected (1). Both old
inventories contribute two vulnerable decisions each. System librpm also
checks epoch precedence, leading zeroes, prereleases and caret snapshots.

The FIRST scripts used to produce the CVSS table have SHA-256 digests
`382adaab554ceba55251eaa2550108bc81eea951427ad7cbdb961b8b67508c69` (3.0)
and `0f9b9d8000cbc0cc2201170bc9fcbab35a2c728746e52082cb88419db6b545eb` (3.1).

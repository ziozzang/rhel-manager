# Red Hat product URLs

The 50 rows in `redhat-vex.tsv` are excerpts from Red Hat Product Security's
[CSAF VEX feed](https://security.access.redhat.com/data/csaf/v2/vex/).
Each row contains the CVE, product ID, repository ID, repository distribution,
and the published package URL. The original document for each CVE is
`https://security.access.redhat.com/data/csaf/v2/vex/<year>/<lowercase-cve>.json`.
Red Hat publishes these data under [CC BY 4.0](https://access.redhat.com/security/data).

These are repository-qualified x86_64 Hummingbird RPMs. Their product IDs
carry a numeric epoch, including an implicit zero. Nonzero epochs are present
in their URLs. Repository-specific distribution qualifiers are preserved.
The test derives name, version, release and architecture from the separate
product ID and compares parsed package URLs, ignoring qualifier order.

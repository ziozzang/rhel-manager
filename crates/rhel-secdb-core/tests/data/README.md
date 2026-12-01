The UBI 9 inventory was read before installing test tools, from image
sha256:d23de56b875028e6e557a45a635792feecae22f74fe7794dba41198cae0cc16b.
The original 188-row rpm inventory has SHA-256
b40cf560771c5781aec48dfb42ecf6319b34e8d88bd31249c2b4268b5f4a63eb.

ubi9.tsv has CVE, package, product CPE, installed binary NEVRA, CSAF status,
fixed binary NEVRA and reference verdict. The reference was produced using
librpm and the Red Hat VEX product relationships on 2026-12-01. Two curl
packages each have two applicable errata. The 14 rows represent 12 distinct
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

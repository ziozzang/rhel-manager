-- A revision is a complete publisher snapshot for this advisory and vulnerability.
-- Use the publisher's modification time for ordering. A late fetch is only a receipt.
CREATE TABLE IF NOT EXISTS source_revision (
    id INTEGER PRIMARY KEY,
    source TEXT NOT NULL CHECK(source IN ('CSAF','KEV','EPSS','OSV','GHSA','GoVulnDB','RustSec','NVD')),
    advisory TEXT NOT NULL,
    vulnerability TEXT NOT NULL,
    modified_us INTEGER NOT NULL,
    withdrawn INTEGER NOT NULL CHECK(withdrawn IN (0,1)),
    raw BLOB NOT NULL,
    raw_hash TEXT NOT NULL,
    projection_hash TEXT NOT NULL,
    UNIQUE(source, advisory, vulnerability, modified_us, withdrawn, raw_hash, projection_hash)
);
CREATE INDEX IF NOT EXISTS revision_by_vulnerability ON source_revision(vulnerability, source);
CREATE TABLE IF NOT EXISTS source_receipt (
    revision INTEGER NOT NULL REFERENCES source_revision ON DELETE CASCADE,
    collected_us INTEGER NOT NULL,
    PRIMARY KEY(revision,collected_us)
);
-- Older archives may contain revisions that postdate every trusted receipt.
CREATE VIEW IF NOT EXISTS publisher_revision AS
SELECT r.id,r.source,r.advisory,
    CASE WHEN lower(substr(r.vulnerability,1,4))='cve-' THEN 'CVE-'||substr(r.vulnerability,5)
         ELSE r.vulnerability END AS vulnerability,
    r.modified_us,r.withdrawn,r.raw,r.raw_hash,r.projection_hash FROM source_revision r;
CREATE VIEW IF NOT EXISTS observed_revision AS
SELECT r.* FROM publisher_revision r WHERE EXISTS (SELECT 1 FROM source_receipt s
    WHERE s.revision=r.id AND s.collected_us>=r.modified_us);
-- A complete document replaces all its previous aliases, even for out-of-order receipt.
CREATE TABLE IF NOT EXISTS source_document (
    source TEXT NOT NULL, advisory TEXT NOT NULL, modified_us INTEGER NOT NULL,
    PRIMARY KEY(source, advisory)
);
-- Includes raw-only notices and tombstones which name no vulnerability.
CREATE TABLE IF NOT EXISTS source_document_raw (
    source TEXT NOT NULL, advisory TEXT NOT NULL, modified_us INTEGER NOT NULL,
    raw_hash TEXT NOT NULL, raw BLOB NOT NULL, withdrawn INTEGER NOT NULL,
    PRIMARY KEY(source, advisory, modified_us, raw_hash, withdrawn)
);
CREATE TABLE IF NOT EXISTS source_document_receipt (
    source TEXT NOT NULL, advisory TEXT NOT NULL, modified_us INTEGER NOT NULL,
    raw_hash TEXT NOT NULL, collected_us INTEGER NOT NULL,
    PRIMARY KEY(source, advisory, modified_us, raw_hash, collected_us)
);
CREATE TABLE IF NOT EXISTS source_import_history (
    source TEXT PRIMARY KEY, checkpoint TEXT NOT NULL
);
CREATE VIEW IF NOT EXISTS latest_revision AS
SELECT r.* FROM observed_revision r
WHERE NOT EXISTS (SELECT 1 FROM source_document d WHERE d.source=r.source AND d.advisory=r.advisory AND d.modified_us>r.modified_us)
AND NOT EXISTS (SELECT 1 FROM observed_revision n
    WHERE n.source=r.source AND n.advisory=r.advisory AND n.vulnerability=r.vulnerability
    AND n.modified_us>r.modified_us);

-- An inconsistent publisher timestamp cannot win through insertion order.
CREATE VIEW IF NOT EXISTS current_revision AS
SELECT r.* FROM latest_revision r WHERE NOT EXISTS (SELECT 1 FROM source_document_raw d
    WHERE d.source=r.source AND d.advisory=r.advisory AND d.modified_us=r.modified_us
    AND (d.raw_hash<>r.raw_hash OR (d.withdrawn=1 AND r.withdrawn=0)
        OR EXISTS (SELECT 1 FROM source_document_raw v WHERE v.source=d.source AND v.advisory=d.advisory
            AND v.modified_us=d.modified_us AND v.withdrawn<>d.withdrawn)))
AND NOT EXISTS (SELECT 1 FROM observed_revision peer
    WHERE peer.source=r.source AND peer.advisory=r.advisory AND peer.vulnerability=r.vulnerability
    AND peer.modified_us=r.modified_us AND peer.id<>r.id);

CREATE TABLE IF NOT EXISTS source_metric (
    revision INTEGER NOT NULL REFERENCES source_revision ON DELETE CASCADE,
    kind TEXT NOT NULL, value TEXT, vector TEXT, version TEXT, issuer TEXT
);
CREATE INDEX IF NOT EXISTS metric_by_revision ON source_metric(revision);
CREATE TABLE IF NOT EXISTS csaf_product (
    revision INTEGER NOT NULL REFERENCES source_revision ON DELETE CASCADE,
    package TEXT NOT NULL, cpe TEXT NOT NULL, module_stream TEXT NOT NULL,
    arch TEXT, -- NULL denotes an explicit all-architecture product statement.
    status TEXT NOT NULL CHECK(status IN ('fixed','known_not_affected','known_affected','under_investigation')),
    action TEXT, fixed_nevra TEXT, erratum TEXT
);
CREATE INDEX IF NOT EXISTS csaf_by_product ON csaf_product(revision, package, cpe, module_stream);
CREATE INDEX IF NOT EXISTS csaf_by_package ON csaf_product(package,cpe,module_stream,arch,revision);
CREATE TABLE IF NOT EXISTS artifact_range (
    revision INTEGER NOT NULL REFERENCES source_revision ON DELETE CASCADE,
    ecosystem TEXT NOT NULL, package TEXT NOT NULL, constraint_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS range_by_package ON artifact_range(ecosystem,package,revision);

CREATE TABLE IF NOT EXISTS rejected_metric (
    revision INTEGER NOT NULL REFERENCES source_revision ON DELETE CASCADE,
    kind TEXT NOT NULL, reason TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS artifact_normalized_package
ON artifact_range(ecosystem,replace(package,'_','-'),revision);

CREATE INDEX IF NOT EXISTS revision_identity_time
ON source_revision(source,advisory,
    CASE WHEN lower(substr(vulnerability,1,4))='cve-' THEN 'CVE-'||substr(vulnerability,5)
         ELSE vulnerability END,modified_us);

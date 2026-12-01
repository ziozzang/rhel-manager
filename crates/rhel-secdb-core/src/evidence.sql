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
CREATE VIEW IF NOT EXISTS latest_revision AS
SELECT r.* FROM source_revision r
WHERE NOT EXISTS (SELECT 1 FROM source_revision n
    WHERE n.source=r.source AND n.advisory=r.advisory AND n.vulnerability=r.vulnerability
    AND n.modified_us>r.modified_us);

-- An inconsistent publisher timestamp cannot win through insertion order.
CREATE VIEW IF NOT EXISTS current_revision AS
SELECT r.* FROM latest_revision r WHERE NOT EXISTS (SELECT 1 FROM source_revision peer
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

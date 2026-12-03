-- New evidence starts empty. Existing host and campaign data cannot establish receipt.
CREATE TABLE transfer_settings (
    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
    writes_enabled INTEGER NOT NULL CHECK(writes_enabled IN (0,1))
);
INSERT INTO transfer_settings VALUES(1,1);

-- Store the unsigned sequence as canonical decimal text (it can exceed i64::MAX).
CREATE TABLE transfer_releases (
    issuer TEXT NOT NULL,
    purpose TEXT NOT NULL,
    sequence TEXT NOT NULL,
    digest TEXT NOT NULL,
    byte_length INTEGER NOT NULL,
    PRIMARY KEY(issuer,purpose,sequence)
);
CREATE TABLE transfer_events (
    id TEXT PRIMARY KEY NOT NULL,
    parent TEXT REFERENCES transfer_events(id),
    host TEXT REFERENCES hosts(id),
    body TEXT NOT NULL,
    audit_seq INTEGER UNIQUE NOT NULL REFERENCES audit(seq)
);
-- A deployment requests a given registered host once, even if retried with a different id.
CREATE UNIQUE INDEX transfer_deployment_host ON transfer_events(json_extract(body,'$.host_delivery.deployment_id'),host)
    WHERE json_type(body,'$.host_delivery') IS NOT NULL;
CREATE INDEX transfer_children ON transfer_events(parent,audit_seq);
CREATE TRIGGER transfer_events_no_update BEFORE UPDATE ON transfer_events
BEGIN SELECT RAISE(ABORT,'transfer events are append only'); END;
CREATE TRIGGER transfer_events_no_delete BEFORE DELETE ON transfer_events
BEGIN SELECT RAISE(ABORT,'transfer events are append only'); END;
CREATE TRIGGER transfer_releases_no_update BEFORE UPDATE ON transfer_releases
BEGIN SELECT RAISE(ABORT,'transfer releases are immutable'); END;
CREATE TRIGGER transfer_releases_no_delete BEFORE DELETE ON transfer_releases
BEGIN SELECT RAISE(ABORT,'transfer releases are immutable'); END;
PRAGMA user_version=4;

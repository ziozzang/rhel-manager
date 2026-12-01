PRAGMA foreign_keys = ON;
CREATE TABLE IF NOT EXISTS node_ca (
 pin TEXT PRIMARY KEY, der BLOB NOT NULL, signing INTEGER NOT NULL DEFAULT 0
);
CREATE UNIQUE INDEX IF NOT EXISTS single_signer ON node_ca(signing) WHERE signing=1;
CREATE TABLE IF NOT EXISTS node (
 host TEXT PRIMARY KEY, state BLOB NOT NULL, last_lease INTEGER
);
CREATE TABLE IF NOT EXISTS invitation (
 host TEXT PRIMARY KEY, mac BLOB NOT NULL, issued INTEGER NOT NULL,
 expires INTEGER NOT NULL, failures INTEGER NOT NULL DEFAULT 0, used INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS enrollment_budget (
 id INTEGER PRIMARY KEY CHECK(id=1), since INTEGER NOT NULL, failures INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS node_cert (
 fingerprint BLOB PRIMARY KEY, host TEXT NOT NULL REFERENCES node(host), issuer TEXT NOT NULL,
 issued INTEGER NOT NULL, expires INTEGER NOT NULL, revoked INTEGER NOT NULL DEFAULT 0, last_renew INTEGER
);
CREATE INDEX IF NOT EXISTS cert_by_host ON node_cert(host);
CREATE TABLE IF NOT EXISTS node_event (
 host TEXT NOT NULL REFERENCES node(host), rv INTEGER NOT NULL, state BLOB NOT NULL, PRIMARY KEY(host,rv)
);
CREATE TABLE IF NOT EXISTS node_audit (
 id INTEGER PRIMARY KEY, at INTEGER NOT NULL, host TEXT, outcome TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS bootstrap_token (
 id TEXT PRIMARY KEY, mac BLOB NOT NULL, issued INTEGER NOT NULL, expires INTEGER,
 max_uses INTEGER CHECK(max_uses > 0), uses INTEGER NOT NULL DEFAULT 0 CHECK(uses >= 0 AND uses <= max_uses),
 revoked INTEGER NOT NULL DEFAULT 0, failures INTEGER NOT NULL DEFAULT 0, assignment BLOB NOT NULL
);
-- Membership is immutable. A shared token can never take over an existing node.
CREATE TABLE IF NOT EXISTS bootstrap_member (
 host TEXT PRIMARY KEY REFERENCES node(host), token_id TEXT NOT NULL REFERENCES bootstrap_token(id)
);
CREATE INDEX IF NOT EXISTS members_by_token ON bootstrap_member(token_id,host);
CREATE INDEX IF NOT EXISTS revoked_host_audit ON node_audit(host) WHERE outcome='host_revoked';

-- At most one pending successor. The first authenticated use revokes its parent.
CREATE TABLE IF NOT EXISTS renewal (
 parent BLOB PRIMARY KEY REFERENCES node_cert(fingerprint) ON DELETE CASCADE,
 child BLOB NOT NULL UNIQUE REFERENCES node_cert(fingerprint) ON DELETE CASCADE
);

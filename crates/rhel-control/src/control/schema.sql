CREATE TABLE accounts(
    email TEXT PRIMARY KEY,
    role TEXT NOT NULL
);
CREATE TABLE groups_(
    id TEXT PRIMARY KEY,
    owner TEXT NOT NULL REFERENCES accounts(email),
    opens INTEGER NOT NULL,
    closes INTEGER NOT NULL
);
CREATE TABLE hosts(
    id TEXT PRIMARY KEY,
    grp TEXT NOT NULL REFERENCES groups_(id),
    owner TEXT REFERENCES accounts(email),
    opens INTEGER NOT NULL,
    closes INTEGER NOT NULL,
    enroll BLOB UNIQUE,
    deadline INTEGER NOT NULL,
    seen INTEGER,
    credential BLOB UNIQUE,
    inventory TEXT REFERENCES blobs(digest)
);
CREATE TABLE blobs(
    digest TEXT PRIMARY KEY,
    body BLOB
);
CREATE TABLE inventories(
    host TEXT NOT NULL REFERENCES hosts(id),
    digest TEXT NOT NULL REFERENCES blobs(digest),
    at INTEGER NOT NULL,
    PRIMARY KEY(host,digest)
);
CREATE TABLE campaigns(
    id TEXT PRIMARY KEY,
    approved_hash TEXT,
    author TEXT NOT NULL REFERENCES accounts(email),
    approver TEXT REFERENCES accounts(email),
    policy TEXT NOT NULL,
    phase TEXT NOT NULL,
    ring INTEGER NOT NULL DEFAULT 0,
    bake INTEGER,
    created INTEGER NOT NULL,
    expires INTEGER NOT NULL
);
CREATE TABLE targets(
    campaign TEXT NOT NULL REFERENCES campaigns(id),
    host TEXT NOT NULL REFERENCES hosts(id),
    ring INTEGER NOT NULL,
    plan_id TEXT NOT NULL UNIQUE,
    plan TEXT NOT NULL,
    inventory TEXT NOT NULL REFERENCES blobs(digest),
    envelope BLOB,
    status TEXT NOT NULL DEFAULT 'waiting',
    started INTEGER,
    progress INTEGER NOT NULL DEFAULT 0,
    result TEXT,
    compensate INTEGER NOT NULL DEFAULT 0,
    undo TEXT NOT NULL DEFAULT 'none',
    undo_changes TEXT NOT NULL,
    undo_started INTEGER,
    undo_envelope BLOB,
    undo_result TEXT,
    PRIMARY KEY(campaign,host)
);
CREATE INDEX hosts_group ON hosts(grp);
CREATE INDEX target_deadline ON targets(campaign,started) WHERE status='running';
CREATE INDEX targets_ring ON targets(campaign,ring,status);
CREATE INDEX targets_poll ON targets(host,status,undo);
CREATE UNIQUE INDEX host_running ON targets(host) WHERE status IN ('running','unknown') OR undo IN ('requested','ready','running','unknown');
CREATE TABLE audit(
    seq INTEGER PRIMARY KEY,
    at INTEGER NOT NULL,
    actor TEXT NOT NULL,
    event TEXT NOT NULL,
    target TEXT NOT NULL,
    detail TEXT NOT NULL,
    status TEXT NOT NULL,
    origin TEXT NOT NULL,
    request TEXT NOT NULL,
    hash BLOB NOT NULL
);
CREATE TABLE approval_policy(
    required INTEGER NOT NULL
);
INSERT INTO approval_policy VALUES(1);
PRAGMA user_version=1;

ALTER TABLE hosts ADD COLUMN privilege_at INTEGER;
ALTER TABLE targets ADD COLUMN review_leaf TEXT;
CREATE INDEX undo_deadline ON targets(campaign,undo_started) WHERE undo='running';
CREATE INDEX undo_expiry ON targets(campaign,undo_expires) WHERE undo='ready';
CREATE INDEX denied_actor ON audit(actor,at) WHERE status='denied';
CREATE TRIGGER audit_no_update BEFORE UPDATE ON audit BEGIN SELECT RAISE(ABORT,'audit is append only'); END;
CREATE TRIGGER audit_no_delete BEFORE DELETE ON audit BEGIN SELECT RAISE(ABORT,'audit is append only'); END;
ALTER TABLE targets ADD COLUMN received INTEGER;
ALTER TABLE targets ADD COLUMN undo_received INTEGER;
-- Existing on-disk blobs have no recorded length. Reserve their maximum size.
ALTER TABLE blobs ADD COLUMN byte_length INTEGER NOT NULL DEFAULT 16777216;
UPDATE blobs SET byte_length=length(body) WHERE body IS NOT NULL;
CREATE TABLE inventory_usage(total INTEGER NOT NULL);
INSERT INTO inventory_usage SELECT coalesce(sum(byte_length),0) FROM blobs;
CREATE TRIGGER blob_added AFTER INSERT ON blobs BEGIN
    UPDATE inventory_usage SET total=total+NEW.byte_length;
END;
CREATE TRIGGER blob_removed AFTER DELETE ON blobs BEGIN
    UPDATE inventory_usage SET total=total-OLD.byte_length;
END;
PRAGMA user_version=3;

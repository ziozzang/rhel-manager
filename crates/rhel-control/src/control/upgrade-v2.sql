ALTER TABLE targets ADD COLUMN undo_created INTEGER;
ALTER TABLE targets ADD COLUMN undo_expires INTEGER;
ALTER TABLE hosts ADD COLUMN privilege TEXT;
-- v1 never authenticated stored envelopes. Undelivered work needs fresh review.
UPDATE targets SET status='excluded',envelope=NULL WHERE status='waiting' AND envelope IS NOT NULL;
UPDATE targets SET undo='requested',undo_envelope=NULL WHERE undo='ready';
CREATE INDEX credential_denials ON audit(at) WHERE event='credential_rejected';
CREATE TABLE inventory_reclaims(digest TEXT PRIMARY KEY);
PRAGMA user_version=2;

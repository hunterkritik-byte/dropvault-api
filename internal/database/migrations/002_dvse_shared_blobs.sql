-- DVSE content-addressed blobs may be referenced by multiple file records.
ALTER TABLE files DROP CONSTRAINT IF EXISTS files_object_key_key;
CREATE INDEX IF NOT EXISTS files_object_key_idx ON files(object_key);

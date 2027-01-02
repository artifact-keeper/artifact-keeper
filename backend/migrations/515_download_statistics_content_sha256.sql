-- #7639: A hosted path can be replaced without changing its artifact ID.
-- An absent digest is unknown. A backfill from today's HEAD would create
-- false attributions. Old writers can continue to omit this column.
SET LOCAL lock_timeout = '5s';

ALTER TABLE download_statistics
    ADD COLUMN IF NOT EXISTS content_sha256 CHAR(64);

COMMENT ON COLUMN download_statistics.content_sha256 IS
    'SHA-256 of the response revision selected at request time, or NULL if unknown';

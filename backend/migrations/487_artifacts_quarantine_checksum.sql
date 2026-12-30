-- 487_artifacts_quarantine_checksum.sql
-- GHSA-qj5p-g25j-f7cx: an administrator's quarantine release frees only the
-- bytes that were held.
--
-- A row keeps its id when its bytes are overwritten (an If-Match overwrite, a
-- re-upload over a deleted path, a mutable path), and a hold placed on B1
-- stays on the row when B2 is written over it. The release matched the row by
-- id and status only, unless the caller sent `expected_digest`, which the web
-- UI sends only for OCI manifests. An administrator who reviewed B1 and
-- released it from the UI freed B2, which nobody reviewed.
--
-- `quarantine_checksum_sha256` records the bytes the row held when it last
-- entered `quarantined`. A release without a digest lands only while the row
-- still holds them
-- (`quarantine_service::release_bound`); once other bytes are written under
-- the row, the release is refused until an administrator sends their digest.
--
-- Why a trigger stamps it: holds are placed by the upload hold, the
-- administrator's quarantine action, the scanner, the OCI tag carry and the
-- format handlers, and some of them write the status through shared SQL
-- macros. A row trigger covers all of them, including code written after this
-- migration, with one enforcement point (precedent: 261). It fires when the
-- status changes: entering `quarantined` stamps the bytes the row holds;
-- leaving it clears the column. A statement that rewrites a held row's bytes
-- without changing its status (an overwrite under a hold) leaves the stamp on
-- the bytes that were held. A writer that renews a hold over new bytes must
-- therefore keep the status `quarantined` (the upload hold reset lapses a
-- running timed hold in place); taking the row out of `quarantined` and back
-- in would restamp the hold onto the new bytes. So the stamp is the bytes the
-- row had when it last entered `quarantined`, which a hold renewed in place
-- (or escalated by the scanner) keeps; it is not the bytes an administrator
-- reviewed: a client that shows the held content for review sends its digest
-- as `expected_digest` so the release is bound to what was reviewed.
--
-- Holds that exist when this migration runs are NOT stamped: nothing
-- records the bytes they were placed on, and stamping the bytes the row holds
-- now would bless an overwrite that already happened. Their stamp stays NULL,
-- which matches no bytes, so a release without a digest is refused and the
-- administrator releases with the digest they reviewed (`expected_digest`).
-- Cost: ADD COLUMN with no default is catalogue-only and no rows are
-- rewritten; lock_timeout makes the migration fail fast and retry at the next
-- boot rather than queue uploads (precedent: 232, 237, 242, 243, 261).
-- Down path: drop both triggers, the function and the column.
SET LOCAL lock_timeout = '5s';

ALTER TABLE artifacts ADD COLUMN IF NOT EXISTS quarantine_checksum_sha256 CHAR(64);

COMMENT ON COLUMN artifacts.quarantine_checksum_sha256 IS
    'The checksum_sha256 the row had when it last entered quarantined; a hold renewed in '
    'place keeps it (set by trigger artifacts_quarantine_checksum_stamp; NULL when the row '
    'is not quarantined). A release without a digest lands only while checksum_sha256 still '
    'equals it (GHSA-qj5p-g25j-f7cx).';

CREATE OR REPLACE FUNCTION ak_artifacts_quarantine_checksum_stamp()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF NEW.quarantine_status = 'quarantined' THEN
        NEW.quarantine_checksum_sha256 := NEW.checksum_sha256;
    ELSE
        NEW.quarantine_checksum_sha256 := NULL;
    END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS artifacts_quarantine_checksum_stamp ON artifacts;
CREATE TRIGGER artifacts_quarantine_checksum_stamp
    BEFORE UPDATE OF quarantine_status ON artifacts
    FOR EACH ROW
    WHEN (OLD.quarantine_status IS DISTINCT FROM NEW.quarantine_status)
    EXECUTE FUNCTION ak_artifacts_quarantine_checksum_stamp();

DROP TRIGGER IF EXISTS artifacts_quarantine_checksum_stamp_insert ON artifacts;
CREATE TRIGGER artifacts_quarantine_checksum_stamp_insert
    BEFORE INSERT ON artifacts
    FOR EACH ROW
    WHEN (NEW.quarantine_status = 'quarantined')
    EXECUTE FUNCTION ak_artifacts_quarantine_checksum_stamp();

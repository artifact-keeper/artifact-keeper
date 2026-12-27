-- 486_scan_verdicts_bound_to_bytes.sql
-- GHSA-g5cx-gp8x-3whr: a scan verdict and a signature speak for the bytes
-- they were made on, not for the artifact row.
--
-- A write of different bytes under an existing row (an If-Match overwrite, a
-- re-upload over a deleted path, a versioning-enabled or mutable path, an
-- Incus PUT) keeps the row id. Every gate read `scan_results` by
-- `artifact_id` alone, so the new bytes were judged on the old bytes' scan:
-- served under `block_unscanned`, and, with a late or reused scan, served
-- with findings under `max_severity`. The promotion `require_signature`
-- gates read the `used_for_signing` marker the same way.
--
-- 1. `current_scan_results`: an artifact's scan rows whose checksum is the
--    checksum the row holds now. The gate reads (`scan_state`, the policy
--    service, promotion) select from it. `artifact_current_scan_ids` (316)
--    keeps its definition here: replicas of the previous release count
--    findings through it during a rolling upgrade, and rows the backfill
--    (492) has not reached yet name no bytes. Migration 493, after 492,
--    redefines it over these reads, so `scan_findings_effective` readers
--    grade the current bytes only. Same signature, so no caller changes.
-- 2. A scan row written without a checksum (external submissions, MCP lint
--    and drift) is stamped with the bytes the artifact holds when the row is
--    written, by a trigger, so a writer, including one on an older replica
--    during a rolling upgrade, cannot leave a verdict that drops out. A row
--    written with a past `created_at` (a backup restore) is stamped by the
--    rule 492 applies: only when the artifact row has not been written since
--    the scan, or when it carries findings. Otherwise its bytes are unknown
--    and it stays NULL.
-- 3. Rows written before this migration without a checksum are stamped by
--    migration 492, a `-- no-transaction` backfill that commits per batch,
--    so this file holds its locks only for catalog work and the small
--    signature-marker update. Until 492 has run they read as no scan.
-- 4. Signature markers written before this migration name no bytes. The
--    rule 492 applies to scan rows stamps the artifact's checksum where the
--    artifact row has not been written since it was signed. The rest no longer satisfy
--    `require_signature` and the artifact has to be signed again. One
--    statement: `signing_key_audit` holds a row per key event, not per
--    artifact. Re-running is safe: a stamped marker is skipped.
--
-- Migration 483 (GHSA-x3mh) marks some completed scan rows `partial`; it
-- does not touch checksums or `artifact_current_scan_ids`, and its rows are
-- graded through this view like any other.
--
-- 5. `artifact_scan_results(artifact, checksum)` and
--    `artifact_scan_ids_for(artifact, checksum)`: the same reads for given
--    bytes. A scan deciding its own verdict reads the scans of the bytes it
--    read, which the row may no longer hold (an OCI tag moved to another
--    image while the scan ran). 493 makes `artifact_current_scan_ids`
--    `artifact_scan_ids_for(id, NULL)`.
--
-- Digests are compared without case: a chunked upload to a cloud backend
-- stores the digest as the client declared it, which can be upper case, and a
-- scan names the bytes it read in lower case. The rows are found by
-- `artifact_id`, so no index is lost.
--
-- Down path: drop the trigger and its function, drop
-- `artifact_scan_ids_for`, `artifact_scan_results` and the view. The stamped
-- checksums are correct data and can stay.

SET LOCAL lock_timeout = '5s';

CREATE OR REPLACE VIEW current_scan_results AS
SELECT sr.*
FROM scan_results sr
JOIN artifacts a ON a.id = sr.artifact_id
WHERE LOWER(sr.checksum_sha256) = LOWER(a.checksum_sha256);

COMMENT ON VIEW current_scan_results IS
    'The scan_results rows of the bytes each artifact holds now (GHSA-g5cx-gp8x-3whr). '
    'Every gate reads scans through this view. Recreate it after adding a column '
    'to scan_results that a gate needs.';

-- The scan rows of given bytes under an artifact row: those whose checksum
-- is `p_checksum`, or the checksum the artifact holds now when it is NULL
-- (then the same rows as `current_scan_results`). The gates pass NULL. A scan
-- deciding its own verdict passes the bytes it read, which the row may no
-- longer hold (an OCI tag moved to another image during the scan).
CREATE OR REPLACE FUNCTION artifact_scan_results(p_artifact_id UUID, p_checksum TEXT)
RETURNS SETOF scan_results
LANGUAGE sql STABLE PARALLEL SAFE
AS $$
    SELECT sr.*
    FROM scan_results sr
    JOIN artifacts a ON a.id = sr.artifact_id
    WHERE sr.artifact_id = p_artifact_id
      AND LOWER(sr.checksum_sha256) = LOWER(COALESCE(p_checksum::bpchar, a.checksum_sha256))
$$;

-- 316's body over `artifact_scan_results`: the scans that decide for the
-- bytes `p_checksum` (NULL: the bytes the artifact holds now).
CREATE OR REPLACE FUNCTION artifact_scan_ids_for(p_artifact_id UUID, p_checksum TEXT)
RETURNS TABLE (scan_result_id UUID)
LANGUAGE sql STABLE PARALLEL SAFE
AS $$
    WITH bytes AS (
        SELECT * FROM artifact_scan_results(p_artifact_id, p_checksum)
    ), baseline AS (
        SELECT DISTINCT ON (scan_type) id, scan_type, created_at
        FROM bytes
        WHERE status = 'completed'
          AND COALESCE(scan_completeness, 'complete') = 'complete'
          AND scan_type <> 'external'
        ORDER BY scan_type, completed_at DESC NULLS LAST, created_at DESC
    )
    SELECT sr.id
    FROM bytes sr
    LEFT JOIN baseline b ON b.scan_type = sr.scan_type
    WHERE b.id IS NULL OR sr.id = b.id OR sr.created_at > b.created_at
$$;

CREATE OR REPLACE FUNCTION scan_results_stamp_checksum()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    -- A row written now names the bytes the artifact holds. A row carrying
    -- an earlier `created_at` (restored from a backup) names them only if the
    -- artifact row has not been written since, the rule 492 applies; one
    -- with findings is stamped either way, so they still count against the
    -- bytes the artifact holds (fail closed).
    IF NEW.checksum_sha256 IS NULL THEN
        SELECT a.checksum_sha256 INTO NEW.checksum_sha256
        FROM artifacts a
        WHERE a.id = NEW.artifact_id
          AND (NEW.created_at >= now()
               OR a.updated_at <= NEW.created_at
               OR COALESCE(NEW.findings_count, 0) > 0);
    END IF;
    RETURN NEW;
END
$$;

DROP TRIGGER IF EXISTS scan_results_stamp_checksum ON scan_results;
CREATE TRIGGER scan_results_stamp_checksum
    BEFORE INSERT ON scan_results
    FOR EACH ROW EXECUTE FUNCTION scan_results_stamp_checksum();

UPDATE signing_key_audit ska
   SET details = ska.details
                 || jsonb_build_object('checksum_sha256', LOWER(TRIM(a.checksum_sha256)))
  FROM artifacts a
 WHERE ska.action = 'used_for_signing'
   AND NOT (ska.details ? 'checksum_sha256')
   AND a.id::text = ska.details->>'artifact_id'
   AND a.updated_at <= ska.created_at;

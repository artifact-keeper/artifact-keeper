-- 493_scan_ids_bound_to_bytes.sql
-- GHSA-g5cx-gp8x-3whr, the last step of 486 and 492: `artifact_current_scan_ids`
-- (316) becomes the scans of the bytes the artifact holds now, so the
-- `scan_findings_effective` readers (the severity gates, acknowledgements,
-- promotion, MCP health) grade those bytes only. Same signature, so no caller
-- changes.
--
-- It is its own migration, after the backfill, because replicas of the
-- previous release count findings through this function during a rolling
-- upgrade: switched before 492 had stamped the old rows, it would drop their
-- findings for as long as the backfill runs.
--
-- Down path: restore the definition from 316.

SET LOCAL lock_timeout = '5s';

CREATE OR REPLACE FUNCTION artifact_current_scan_ids(p_artifact_id UUID)
RETURNS TABLE (scan_result_id UUID)
LANGUAGE sql STABLE PARALLEL SAFE
AS $$
    SELECT scan_result_id FROM artifact_scan_ids_for(p_artifact_id, NULL)
$$;

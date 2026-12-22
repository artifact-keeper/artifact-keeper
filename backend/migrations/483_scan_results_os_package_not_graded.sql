-- no-transaction
-- A hosted Debian, RPM or Alpine package used to be scanned with no distribution
-- release, which grades nothing, and the scan was recorded complete and clean.
-- The same file in a repository of any other format, which has no distribution,
-- still is not graded. It is matched here by extension alone. An `.apk` is
-- matched only in Alpine repositories and the generic family (`generic`,
-- `github`, `mise`, `aqua`): elsewhere it is nearly always an Android package,
-- and an Alpine one is found by its next scan, which reads the bytes. Stop
-- those rows reading as fully assessed: `partial`
-- makes the repository's grade status `incomplete` the next time its score is
-- recalculated (after any scan in it), and they say why. Stored scores are left
-- as they are: a missing `repo_security_scores` row reads `unrated` (#4336), which
-- every gate that accepts only `rated` or `incomplete` refuses for the whole
-- repository, and this migration refuses nothing.
--
-- None of this refuses anything at upgrade. The download gate evaluates policy on
-- every download, so these rows do not get the reasons block_unscanned refuses
-- (scan_state::OS_RELEASE_UNKNOWN_REASON). A row whose artifact has another scan
-- of the same scanner with findings is left alone, whatever that scan's status
-- (a scan that failed after writing findings has them on record with a zero
-- count): `artifact_current_scan_ids` grades every row once no complete one is
-- left, so it would read those findings again and refuse the package. An
-- `external` row is a vendor's own submission, not this scanner's. See
-- docs/security/scan-on-proxy.md for the rollout.
--
-- Batches of 5000 scan rows by primary key, each under SET LOCAL lock_timeout
-- '5s' with up to five retries. Idempotent: a re-run finds nothing `complete`.
DO $migration$
DECLARE
    cursor_id uuid := '00000000-0000-0000-0000-000000000000';
    batch_end uuid;
    attempt integer;
BEGIN
    LOOP
        attempt := 0;
        LOOP
            BEGIN
                SET LOCAL lock_timeout = '5s';
                WITH page AS (
                    SELECT id
                      FROM scan_results
                     WHERE id > cursor_id
                     ORDER BY id
                     LIMIT 5000
                ), marked AS (
                    UPDATE scan_results s
                       SET scan_completeness = 'partial',
                           scan_completeness_reason = CASE
                               WHEN r.format::text IN ('debian', 'rpm', 'alpine')
                               THEN 'scanned before operating-system packages were graded against a distribution release; rescan to grade it'
                               ELSE 'named as an operating-system package in a repository with no distribution release, so it was not graded'
                           END
                      FROM page p, artifacts a, repositories r
                     WHERE s.id = p.id
                       AND a.id = s.artifact_id
                       AND r.id = a.repository_id
                       AND s.status = 'completed'
                       AND s.scan_completeness = 'complete'
                       AND s.scan_type <> 'external'
                       AND s.pin_identity IS NULL
                       AND s.findings_count = 0
                       AND (lower(a.path) ~ '\.(deb|udeb|ddeb|rpm)$'
                            OR (lower(a.path) ~ '\.apk$'
                                AND r.format::text IN ('alpine', 'generic', 'github', 'mise', 'aqua')))
                       AND NOT EXISTS (
                           SELECT 1
                             FROM scan_results other
                            WHERE other.artifact_id = s.artifact_id
                              AND other.scan_type = s.scan_type
                              AND other.id <> s.id
                              AND (other.findings_count > 0
                                   OR EXISTS (SELECT 1
                                                FROM scan_findings f
                                               WHERE f.scan_result_id = other.id))
                       )
                )
                SELECT id INTO batch_end FROM page ORDER BY id DESC LIMIT 1;
                EXIT;
            EXCEPTION WHEN lock_not_available THEN
                attempt := attempt + 1;
                IF attempt >= 5 THEN
                    RAISE;
                END IF;
                PERFORM pg_sleep(attempt);
            END;
        END LOOP;
        COMMIT;

        EXIT WHEN batch_end IS NULL;
        cursor_id := batch_end;
    END LOOP;
END
$migration$;

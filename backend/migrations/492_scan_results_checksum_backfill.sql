-- no-transaction
-- 492_scan_results_checksum_backfill.sql
-- GHSA-g5cx-gp8x-3whr, the backfill half of 486: stamp each scan row written
-- before 486 without a checksum with the artifact's checksum, where the
-- artifact row has not been written since the scan row was created
-- (`artifacts.updated_at`, which every upload upsert sets). A row that
-- carries findings (`findings_count`, or a `scan_findings` row) is stamped
-- either way: its findings then count against the bytes the artifact holds,
-- which can only refuse them, where left NULL they would drop out of every
-- gate (an external scanner's finding on a rewritten row). The rest stay
-- NULL and read as no scan: an artifact whose bytes may have changed since
-- its clean scan reads as unscanned until it is scanned again. Any write of
-- the row counts, including a trash restore or a metadata fix that left the
-- bytes unchanged; that fails closed.
--
-- A single `DO` block (the file's only statement, so `COMMIT` works inside
-- it) that walks every row by id in keyset batches of 5000 and stamps the
-- NULL ones among them, committing after each batch, with `lock_timeout`
-- set per batch and a batch that hits `lock_not_available` retried up to
-- five times. The walk reads the primary key, so each batch costs its 5000
-- rows whatever share of the table is NULL. Each batch holds row locks only
-- on the rows it stamps, and only until its own commit; no table lock is
-- taken, so scan writers on other replicas keep going during a rolling
-- upgrade. Rows 486's trigger stamps are never NULL, so the backfill covers
-- only rows from before 486.
--
-- `artifact_current_scan_ids` keeps 316's definition until this has run:
-- 493 switches it, so replicas of the previous release keep counting the
-- findings of rows not stamped yet.
--
-- Measured on Postgres 18 with 1,000,000 scan rows over 100,000 artifacts
-- (one transaction, before the split): 7.7 s with 10% of rows unstamped,
-- 42 s with every row unstamped, 2.2 s for a run that finds nothing to
-- stamp. Interrupted, it starts again from the lowest id at the next boot:
-- a stamped row is no longer NULL and is skipped, and a row left NULL (its
-- artifact written since) is read again and left NULL.
--
-- Down path: none needed; the stamped checksums are correct data.
DO $$
DECLARE
    last_id UUID := '00000000-0000-0000-0000-000000000000';
    next_id UUID;
    attempt integer;
BEGIN
    LOOP
        attempt := 0;
        LOOP
            BEGIN
                SET LOCAL lock_timeout = '5s';
                WITH batch AS (
                    SELECT id FROM scan_results
                     WHERE id > last_id
                     ORDER BY id
                     LIMIT 5000
                ), stamped AS (
                    UPDATE scan_results sr
                       SET checksum_sha256 = a.checksum_sha256
                      FROM batch b, artifacts a
                     WHERE sr.id = b.id
                       AND sr.checksum_sha256 IS NULL
                       AND a.id = sr.artifact_id
                       AND (a.updated_at <= sr.created_at
                            OR sr.findings_count > 0
                            OR EXISTS (SELECT 1 FROM scan_findings f
                                        WHERE f.scan_result_id = sr.id))
                )
                SELECT batch.id INTO next_id FROM batch ORDER BY batch.id DESC LIMIT 1;
                EXIT;
            EXCEPTION WHEN lock_not_available THEN
                attempt := attempt + 1;
                IF attempt >= 5 THEN
                    RAISE;
                END IF;
                PERFORM pg_sleep(attempt);
            END;
        END LOOP;
        EXIT WHEN next_id IS NULL;
        last_id := next_id;
        COMMIT;
        PERFORM pg_sleep(0.05);
    END LOOP;
END
$$;

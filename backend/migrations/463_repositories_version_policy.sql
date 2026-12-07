-- #5872: which Maven versions a hosted Maven or Gradle repository accepts.
-- 'mixed' is the behaviour before the policy existed
--
-- The constant default is catalog-only (no rewrite). The CHECK sits on the
-- column it adds, so it is an expand: no earlier release writes
-- version_policy. Adding it still takes ACCESS EXCLUSIVE on `repositories`,
-- which nearly every request reads, so each attempt waits at most 5s for the
-- lock and backs off, up to five attempts, like 340
DO $$
DECLARE
    attempt INT := 0;
BEGIN
    LOOP
        BEGIN
            SET LOCAL lock_timeout = '5s';
            ALTER TABLE repositories
                ADD COLUMN IF NOT EXISTS version_policy TEXT NOT NULL DEFAULT 'mixed'
                    CHECK (version_policy IN ('mixed', 'release', 'snapshot'));
            EXIT;
        EXCEPTION WHEN lock_not_available OR deadlock_detected THEN
            attempt := attempt + 1;
            IF attempt >= 5 THEN
                RAISE;
            END IF;
            PERFORM pg_sleep(attempt);
        END;
    END LOOP;
END $$;

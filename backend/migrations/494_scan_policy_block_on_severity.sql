-- 492_scan_policy_block_on_severity.sql
-- #7472: scan_policies.block_on_severity, whether findings above a policy's
-- max_severity refuse the artifact.
--
-- TRUE (the default, and every existing policy): as before, the download gate
-- refuses the artifact and the promotion gate blocks the promotion.
-- FALSE: the findings are still graded and reported, but only as a warning.
-- The download gate serves the artifact, and the promotion gate promotes it
-- with the findings in policy_violations and in promotion_history. The other
-- checks of the policy (block_unscanned, block_on_fail, block_uncataloged,
-- the age gates, require_signature, predicates) still block.
--
-- Rolling upgrade: additive only. An older replica never reads the column and
-- keeps blocking, so the outcome of a download or promotion under a policy set
-- to FALSE depends on which replica serves it until the upgrade finishes.
--
-- Cost: catalogue-only (a constant default, PostgreSQL 11+).
SET LOCAL lock_timeout = '5s';

ALTER TABLE scan_policies
    ADD COLUMN IF NOT EXISTS block_on_severity BOOLEAN NOT NULL DEFAULT true;

-- Down path: rollback is SKIP_MIGRATIONS=true on the older release (see
-- docs/operations/rollback.md); it never reads the column, so it can stay. To
-- remove it by hand:
--   ALTER TABLE scan_policies DROP COLUMN IF EXISTS block_on_severity;

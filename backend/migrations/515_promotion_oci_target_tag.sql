-- 515_promotion_oci_target_tag.sql
-- #7507: a Docker/OCI image can be promoted under another tag than the
-- source's (`target_tag` on the single-artifact promote route and on an
-- approval request). The history keeps both references: `source_tag` is the
-- source's reference (a tag or a digest), `target_tag` the tag the image got
-- in the target. An approval request records the `target_tag` it was filed
-- for, and an approval is spent only by a promotion with the same one: a
-- request without it (every request filed before this migration) spends only
-- for a promotion without `target_tag`. All three stay NULL for every
-- promotion and request without `target_tag`.
--
-- Expand-only: three nullable columns, no default, no backfill. A replica on
-- the previous release neither reads nor writes them. The short lock timeout
-- keeps the brief ACCESS EXCLUSIVE locks from queueing behind a long reader.
-- Down path: drop the three columns.
SET LOCAL lock_timeout = '5s';

ALTER TABLE promotion_history
    ADD COLUMN IF NOT EXISTS source_tag TEXT,
    ADD COLUMN IF NOT EXISTS target_tag TEXT;

ALTER TABLE promotion_approvals
    ADD COLUMN IF NOT EXISTS target_tag TEXT;

COMMENT ON COLUMN promotion_history.source_tag IS
    'Source reference of an OCI image promoted under target_tag; NULL otherwise';
COMMENT ON COLUMN promotion_history.target_tag IS
    'Tag an OCI image was promoted under in the target; NULL when it kept the source reference';
COMMENT ON COLUMN promotion_approvals.target_tag IS
    'Tag the OCI image gets in the target when approved; NULL to keep the source reference. Spent only by a promotion with the same target_tag';

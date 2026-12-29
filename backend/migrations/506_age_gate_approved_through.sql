-- Migration 506: what an age-gate approval covers (GHSA-c9jr-fpp4-f257).
--
-- A review has one row per version, but a PyPI release can gain files later. An
-- approval used to cover every file published before the moment it was made, so it
-- also covered one that was uploaded while the review waited and that nobody saw.
--
--   approved_through -- the publish time of the newest file the approval was based
--       on, or requested_at when the review recorded no publish time. A file
--       published later is not covered.
--
-- NULL on an approval made before this migration. Such an approval covers the files
-- published before it was made (reviewed_at), so the upgrade withdraws none.
-- A nullable column without a default is catalog-only. age_gate_reviews holds one
-- row per gated (package, version) and is not in the migration-safety HOT_TABLES set.

ALTER TABLE age_gate_reviews
    ADD COLUMN IF NOT EXISTS approved_through TIMESTAMPTZ;

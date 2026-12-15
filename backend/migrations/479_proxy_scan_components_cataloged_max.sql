-- Keep, per scanned digest, the largest component catalog any recorded scan
-- has reported.
--
-- The rescan rule (#3396) lets a `clean` rescan replace a `vulnerable` verdict
-- only when the rescan cataloged at least as many components as the verdict
-- was graded on. It compared against `components_cataloged`, which every scan
-- overwrites, so a partial rescan that still reported a finding lowered the
-- bar and a second partial rescan could then clear the verdict. The bytes
-- behind a digest never change, so a scan that sees fewer components saw less
-- of the same package: the bar is the most any scan has seen.
--
-- `components_cataloged` keeps its meaning (what the CURRENT verdict was
-- graded on; shown in the proxy-scans view and read by the "graded nothing"
-- check). This column only ever grows. NULL means no scan has recorded a
-- catalog since this migration; readers take the larger of the two columns,
-- so existing rows need no backfill.
ALTER TABLE proxy_scan_results
    ADD COLUMN IF NOT EXISTS components_cataloged_max INTEGER
        CHECK (components_cataloged_max >= 0);

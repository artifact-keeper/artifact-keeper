-- Unlike the historical SBOM inventory, license admission uses exactly the
-- declarations in one verdict. NULL array elements stand for missing evidence.
-- Older replicas may refresh scanned_at without updating these columns.
ALTER TABLE proxy_scan_results
    ADD COLUMN IF NOT EXISTS license_snapshot TEXT[],
    ADD COLUMN IF NOT EXISTS license_snapshot_at TIMESTAMPTZ;

-- Listing a tag does not establish that the public mirror has cached its ZIP.
-- Only a successful cached-only ZIP probe can supply this observation.
ALTER TABLE age_gate_version_observations ADD COLUMN go_zip_cached_at timestamptz,
    ADD COLUMN go_zip_probe_failed_at timestamptz;

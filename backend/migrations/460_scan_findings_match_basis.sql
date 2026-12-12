-- #5179: record how firmly a finding was matched to the installed version.
--
-- A finding that was evaluated against a bounded version range is stronger
-- evidence than one matched with no usable version bounds, an ambiguous
-- identity, or an engine that gave no detail. The basis is recorded per
-- finding so operators and policy can tell them apart without changing gate
-- behaviour by default.
--
-- Values:
--   unknown            legacy rows / not classified
--   version_evaluated  matched against a bounded version range
--   no_version_bounds  advisory had no usable version bounds (or only GIT)
--   ambiguous_identity component identity match was ambiguous (e.g. CPE)
--   engine_reported    engine reported the match but gave no detail here
--
-- Cost: ADD COLUMN ... NOT NULL DEFAULT <constant> is catalogue-only on
-- PostgreSQL 11+. The CHECK is NOT VALID so adding it does not scan existing
-- rows; new rows are validated from now on.
ALTER TABLE scan_findings
    ADD COLUMN IF NOT EXISTS match_basis TEXT NOT NULL DEFAULT 'unknown';

ALTER TABLE scan_findings
    ADD CONSTRAINT scan_findings_match_basis_check
    CHECK (match_basis IN (
        'unknown',
        'version_evaluated',
        'no_version_bounds',
        'ambiguous_identity',
        'engine_reported'
    )) NOT VALID;

ALTER TABLE proxy_scan_findings
    ADD COLUMN IF NOT EXISTS match_basis TEXT NOT NULL DEFAULT 'unknown';

ALTER TABLE proxy_scan_findings
    ADD CONSTRAINT proxy_scan_findings_match_basis_check
    CHECK (match_basis IN (
        'unknown',
        'version_evaluated',
        'no_version_bounds',
        'ambiguous_identity',
        'engine_reported'
    )) NOT VALID;

-- Recreate the read view so it exposes match_basis. The column is appended at
-- the end to keep the existing column order stable for readers that select by
-- name (sqlx FromRow maps by name).
DROP VIEW IF EXISTS scan_findings_effective;
CREATE VIEW scan_findings_effective AS
SELECT
    sf.id,
    sf.scan_result_id,
    sf.artifact_id,
    sf.severity,
    sf.title,
    sf.description,
    sf.cve_id,
    sf.affected_component,
    sf.affected_version,
    sf.fixed_version,
    sf.source,
    sf.source_url,
    sf.created_at,
    sf.finding_class,
    sf.match_basis,
    (ack.id IS NOT NULL) AS is_acknowledged,
    ack.id AS acknowledgement_id,
    ack.acknowledged_by,
    ack.reason AS acknowledged_reason,
    ack.acknowledged_at,
    ack.expires_at AS acknowledgement_expires_at
FROM scan_findings sf
LEFT JOIN (
    SELECT DISTINCT ON (a.id, fa.finding_class, fa.advisory_key, fa.component_key,
                        fa.component_version_key)
        a.id AS artifact_id,
        fa.id,
        fa.finding_class,
        fa.advisory_key,
        fa.component_key,
        fa.component_version_key,
        fa.max_severity_rank,
        fa.acknowledged_by,
        fa.reason,
        fa.acknowledged_at,
        fa.expires_at
    FROM finding_acknowledgements fa
    JOIN artifacts a
      ON a.checksum_sha256 = fa.checksum_sha256
     AND (fa.repository_id = a.repository_id OR fa.repository_id IS NULL)
    WHERE fa.revoked_at IS NULL
      AND (fa.expires_at IS NULL OR fa.expires_at > NOW())
    ORDER BY a.id, fa.finding_class, fa.advisory_key, fa.component_key,
             fa.component_version_key, (fa.repository_id IS NULL), fa.acknowledged_at DESC
) ack
  ON ack.artifact_id = sf.artifact_id
 AND ack.finding_class = sf.finding_class
 AND ack.advisory_key = finding_advisory_key(sf.cve_id, sf.title)
 AND ack.component_key = finding_component_key(sf.affected_component)
 AND ack.component_version_key = finding_component_key(sf.affected_version)
 AND finding_severity_rank(sf.severity) <= ack.max_severity_rank;

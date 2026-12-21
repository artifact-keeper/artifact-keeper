-- #5233: show scanner fix state and match-type evidence, and allow a
-- repository to block only when a fix actually exists.
--
-- Grype reports two facts the old schema discarded: `vulnerability.fix.state`
-- (`fixed` / `not-fixed` / `wont-fix`) and `matchDetails[].type` (e.g.
-- `exact-direct-match` vs `cpe-match`). Without them an operator cannot tell a
-- distribution-package match backed by a backport from a CPE guess, nor why a
-- CVE with no available fix blocked a build. Both are stored as normalized
-- lowercase tokens; `unknown` is explicit for scanners and legacy rows that
-- did not report the field at all.
--
-- `proxy_scan_results.has_fix_available` is the digest-level answer the inline
-- gate consults when `scan_configs.block_only_if_fix_available` is opted in.
-- NULL means "recorded before this evidence existed" and MUST fail closed:
-- the gate keeps blocking, as it did before the opt-in was available.
--
-- All columns are additive. `scan_findings_effective` is extended in place
-- (CREATE OR REPLACE may append columns) rather than dropped, so no reader is
-- blocked by a view rebuild.
ALTER TABLE scan_findings
    ADD COLUMN IF NOT EXISTS fix_state TEXT,
    ADD COLUMN IF NOT EXISTS match_type TEXT;

CREATE OR REPLACE VIEW scan_findings_effective AS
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
    (ack.id IS NOT NULL) AS is_acknowledged,
    ack.id AS acknowledgement_id,
    ack.acknowledged_by,
    ack.reason AS acknowledged_reason,
    ack.acknowledged_at,
    ack.expires_at AS acknowledgement_expires_at,
    COALESCE(sf.fix_state, 'unknown') AS fix_state,
    COALESCE(sf.match_type, 'unknown') AS match_type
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

ALTER TABLE proxy_scan_findings
    ADD COLUMN IF NOT EXISTS fix_state TEXT,
    ADD COLUMN IF NOT EXISTS match_type TEXT;

ALTER TABLE proxy_scan_results
    ADD COLUMN IF NOT EXISTS has_fix_available BOOLEAN,
    ADD COLUMN IF NOT EXISTS max_fixable_severity TEXT;

-- Default false keeps every existing repository on the historical
-- block-on-any posture; only an explicit opt-in narrows the gate.
ALTER TABLE scan_configs
    ADD COLUMN IF NOT EXISTS block_only_if_fix_available BOOLEAN NOT NULL DEFAULT false;

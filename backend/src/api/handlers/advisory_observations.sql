-- Match observations before joining them to locations. Neither the presence
-- nor the date of a download is evidence that a scanner saw a vulnerability.
WITH hosted AS (
    SELECT DISTINCT 'hosted'::text AS kind, a.repository_id, a.path::text,
           a.version::text, a.id AS artifact_id, sr.checksum_sha256::text AS digest,
           sf.affected_component::text AS component, sf.affected_version::text AS component_version,
           sr.scan_type::text AS scanner, sf.source::text AS source, sr.id AS scan_id,
           COALESCE(sr.completed_at, sr.created_at) AS observed_at,
           -- Acknowledgements follow the scanned bytes, even after a path overwrite.
           EXISTS (
               SELECT FROM finding_acknowledgements fa
                WHERE fa.checksum_sha256 = sr.checksum_sha256
                  AND (fa.repository_id = a.repository_id OR fa.repository_id IS NULL)
                  AND fa.revoked_at IS NULL AND (fa.expires_at IS NULL OR fa.expires_at > now())
                  AND fa.finding_class = sf.finding_class
                  AND fa.advisory_key = finding_advisory_key(sf.cve_id, sf.title)
                  AND fa.component_key = finding_component_key(sf.affected_component)
                  AND fa.component_version_key = finding_component_key(sf.affected_version)
                  AND fa.max_severity_rank >= finding_severity_rank(sf.severity)
           ) AS acknowledged, sr.scan_completeness::text AS completeness,
           CASE
             WHEN a.is_deleted OR sr.checksum_sha256 IS DISTINCT FROM a.checksum_sha256
               THEN 'historical'
             WHEN sr.status <> 'completed' THEN 'incomplete'
             WHEN sr.scan_type <> 'external' AND EXISTS (
                 SELECT 1 FROM scan_results newer
                  WHERE newer.artifact_id = a.id AND newer.scan_type = sr.scan_type
                    AND newer.checksum_sha256 = sr.checksum_sha256 AND newer.status = 'completed'
                    AND coalesce(newer.scan_completeness, 'complete') = 'complete'
                    AND (COALESCE(newer.completed_at, '-infinity'), newer.created_at, newer.id)
                      > (COALESCE(sr.completed_at, '-infinity'), sr.created_at, sr.id)
             ) THEN 'historical'
             WHEN sr.scan_completeness IN ('partial', 'not_cataloged') THEN 'incomplete'
             ELSE 'current'
           END AS state
      FROM scan_findings sf
      JOIN scan_results sr ON sr.id = sf.scan_result_id AND sr.artifact_id = sf.artifact_id
      JOIN artifacts a ON a.id = sr.artifact_id AND a.repository_id = sr.repository_id
     WHERE UPPER(BTRIM(sf.cve_id)) = UPPER($1)
       AND ($2::uuid IS NULL OR a.repository_id = $2)
), proxy AS (
    SELECT DISTINCT 'proxy'::text AS kind, p.repository_id, p.path::text,
           NULL::text AS version, NULL::uuid AS artifact_id, pf.checksum_sha256::text AS digest,
           pf.package_name::text AS component, pf.package_version::text AS component_version,
           pf.scan_type::text AS scanner, NULL::text AS source, ps.id AS scan_id,
           pf.recorded_at AS observed_at, NULL::boolean AS acknowledged,
           ps.scan_completeness::text AS completeness,
           CASE WHEN p.id IS NULL THEN 'uncached'
                WHEN ps.id IS NULL OR ps.verdict = 'error'
                  OR ps.scan_completeness IN ('partial', 'not_cataloged') THEN 'incomplete'
                ELSE 'current' END AS state
      FROM proxy_scan_findings pf
      LEFT JOIN proxy_scan_results ps ON ps.checksum_sha256 = pf.checksum_sha256
                                     AND ps.scan_type = pf.scan_type
      LEFT JOIN proxy_cache_artifacts p ON p.checksum_sha256 = pf.checksum_sha256
     WHERE UPPER(BTRIM(pf.cve_id)) = UPPER($1)
       AND ($2::uuid IS NULL OR p.repository_id = $2)
), observations AS (
    SELECT * FROM hosted UNION ALL SELECT * FROM proxy
)
SELECT * FROM observations
 WHERE ($3::text IS NULL OR state = $3)
 ORDER BY observed_at DESC, kind, repository_id, path, artifact_id, digest,
          scanner, scan_id, source, component, component_version, acknowledged
 LIMIT $4 OFFSET $5

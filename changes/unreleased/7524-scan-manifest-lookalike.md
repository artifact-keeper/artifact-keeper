---
section: Security
issues: [#7524]
risk: behavior-change
migration: none
affects: [all]
action_required: true
---
- **A file that only looks like a container image manifest is scanned like any other file** (#7524, GHSA-c477-cx7v-9vcw). Grype and the Trivy file scanner skipped every file with `/manifests/` in its path, and every file uploaded with an OCI or Docker manifest content type, and `block_unscanned` still let it through. This also hit ordinary packages whose name contains `manifests`, such as `@acme/manifests` on npm. A proxied package was recorded as clean without Grype when the upstream sent it with such a content type and it was scanned by the scan queue (`SCAN_QUEUE_ENABLED`, off by default) or graded again after a vulnerability-database update. A file now counts as an image manifest only when it is a JSON object, and is in a repository of a container format or was pushed, imported or promoted as a manifest. Images, Helm charts, signatures and WebAssembly modules in container repositories are handled as before. If no vulnerability scanner applies to a proxied file, then its scan is inconclusive, and a requested rescan of a proxied image's manifest no longer scans the manifest as a file.

  Files scanned before the upgrade keep their result, and the daily rescan (`SCAN_RESCAN_MAX_PER_DAY`) does not pick them up, because it only repeats completed scans. Once every server is upgraded, an administrator should scan the repositories that hold such files. This query lists them until they are scanned, promoted copies included, because each copy is a file of its own in its repository:

  ```sql
  SELECT DISTINCT r.id, r.key, a.path
    FROM artifacts a
    JOIN repositories r ON r.id = a.repository_id
    JOIN scan_results s ON s.artifact_id = a.id
   WHERE NOT a.is_deleted
     AND s.scan_type = 'grype' AND s.status IN ('not_applicable', 'failed')
     AND a.storage_key NOT LIKE 'oci-manifests/%'
     AND (a.path LIKE '%/manifests/%'
          OR a.content_type LIKE '%vnd.oci.image%'
          OR a.content_type LIKE '%vnd.docker.distribution%'
          OR a.content_type LIKE '%vnd.docker.container%')
     AND NOT EXISTS (SELECT 1 FROM scan_results n
                      WHERE n.artifact_id = a.id AND n.scan_type = 'grype'
                        AND n.status = 'completed');
  ```

  Scan each repository with `POST /api/v1/security/scan` and `{"repository_id": "..."}`. This runs the skipped scanners; `bypass_dedup` is not needed. Files read for the first time can show findings, and a scan policy with a maximum severity can then refuse them.

  Proxied packages recorded as clean without Grype have no scanner version. To find them, list each repository with `GET /api/v1/repositories/{key}/security/proxy-scans`: candidates are `clean` entries whose `components_cataloged` is `null`, and `GET /api/v1/admin/proxy-scan-verdicts/{digest}` then shows whether `scanner_version` is missing. Or query the database:

  ```sql
  SELECT checksum_sha256 FROM proxy_scan_results
   WHERE verdict = 'clean' AND scanner_version IS NULL;
  ```

  Remove each with `DELETE /api/v1/admin/proxy-scan-verdicts/{digest}`, and the next pull scans the package again. Without that, a `fail_open` repository can keep using the verdict for up to 30 days.

---
section: Security
issues: [#7524]
risk: behavior-change
migration: none
affects: [docker, scanning]
action_required: true
---
- **A container image no longer gets the scan result of other content** (#7524, GHSA-c477-cx7v-9vcw). **After the upgrade every hosted image has to be scanned once before its result can be reused or promoted.** Until then, promoting an image that was already scanned gives the target no result, and a target with `block_unscanned` refuses the image. Once every server is upgraded, scan the repositories you promote from, with `POST /api/v1/security/scan` and `{"repository_id": "..."}`, within a day before the next promotion: a clean result can be copied for one day. For an image that was promoted without a result, scan the copy in the target: scanning the source afterwards does not help it. Results that images already have stay in force until a new scan.

  Scan results are reused for identical bytes. An image's manifest uploaded as an ordinary file is one JSON document, in which Grype finds nothing. If the image was pushed within a day, it got that empty result: its layers were never scanned, and `block_unscanned` and a maximum severity let it through. The daily rescan (`SCAN_RESCAN_MAX_PER_DAY`) copied results in the same way. In a container repository, Grype and the Trivy image scanner also took the image to scan from the artifact's path, so a manifest uploaded under another image's digest, or a tag that moved before the scan, got the other image's result. An image manifest that also listed other manifests got the result of one of those. A scan now records whether it read a stored image, and a result is only reused, or copied by a promotion, for the same kind. Both scanners ask for the digest of the stored bytes, and the scan fails if the registry does not have it. The same image in several repositories is still scanned once.

  Verdicts for proxied content are shared by digest too. The manifest of an image, cached as a file by a repository of another format, could be recorded as clean by an ordinary pull from a Maven, Gradle or sbt Remote that scans on proxy, or by a requested rescan. A container repository then served the image, or released a layer that it withheld because of another image. A file that is the manifest of an image or of an artifact with a config, such as a Helm chart, is now never graded, and a clean verdict counts for an image only when a container repository recorded it. Such a manifest published as a `.json` file in a Maven, Gradle or sbt Remote is therefore refused with `423` on every pull under `fail_closed`, and served as `pending` under `fail_open`. Other JSON files are scanned as before. Pull images through a Remote of a container format: through another format, such as `helm` or `generic`, the clean verdict does not count, so every manifest request with scanning on scans the image again.

  This query lists hosted images whose result was copied, promoted copies included, until they have a new one:

  ```sql
  SELECT DISTINCT r.key, a.path, a.id
    FROM scan_results s
    JOIN artifacts a ON a.id = s.artifact_id
    JOIN repositories r ON r.id = a.repository_id
   WHERE NOT a.is_deleted
     AND a.storage_key LIKE 'oci-manifests/%'
     AND s.scan_type = 'grype' AND s.status = 'completed'
     AND s.is_reused AND s.pin_identity IS NULL
     AND NOT EXISTS (SELECT 1 FROM scan_results n
                      WHERE n.artifact_id = a.id AND n.scan_type = 'grype'
                        AND n.status = 'completed' AND n.pin_identity = 'oci-manifest');
  ```

  Scan each with `POST /api/v1/security/scan` and `{"artifact_id": "..."}`. Results taken from another image, as described above, are not listed, because nothing recorded that; scanning the whole repository covers them too. Request these scans only after every server is upgraded: an older server can run a requested scan on top of a new image result, which then has to be repeated.

  For proxied images, a clean verdict from a repository of another format, or from a deleted one, is no longer used, and the next pull scans the image. Two cases cannot be told apart: a clean verdict from a rescan that was requested for a manifest or blob in the container repository itself, and one for an image whose manifest also lists other manifests. This query lists every verdict that could be one, most of them good:

  ```sql
  SELECT checksum_sha256 FROM proxy_scan_results
   WHERE verdict = 'clean' AND pin_identity IS NULL;
  ```

  Remove a verdict with `DELETE /api/v1/admin/proxy-scan-verdicts/{digest}`, and the next pull scans the image again.

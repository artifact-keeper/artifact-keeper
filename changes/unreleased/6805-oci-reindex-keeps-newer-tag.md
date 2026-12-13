---
section: Fixed
issues: [#6805]
risk: low
migration: none
affects: [docker]
action_required: true
---
- **A restart no longer moves a Docker/OCI tag back to an old manifest imported from Artifactory or another migration source** (#6805). The startup OCI migration reindex picks up migrated manifests that no tag names by digest. That is also true of an imported manifest whose tag a later push moved to a newer one, and the reindex then upserted the tag back to the imported manifest, so `docker pull` of a mutable tag returned the old image after every restart. The reindex now only creates a tag that does not exist. A tag that already names another manifest, including one pushed while the reindex runs, keeps it, and the imported manifest is registered under its digest instead, so it stays pullable by digest and is not picked up again. A migrated tag that is really missing is still repaired. A tag that an earlier restart already moved back is not detected: if a tag pulls an older image than you pushed, push it again once after upgrading.

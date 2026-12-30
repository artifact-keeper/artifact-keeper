---
section: Security
issues: [#7524]
risk: behavior-change
migration: none
affects: [npm, remote, virtual, quarantine]
action_required: true
---
- **Rejecting an npm version stored in a Remote repository now also stops that version from being fetched from the upstream** (#7524, GHSA-gg5c-9gc9-j3r4). A Remote serves tarballs from its upstream, so a rejection or a hold on an imported or replicated copy had no effect on a download by name through the npm route. The download now answers `403` for a rejected copy and `409` for a held one. Through a Virtual, that answer is final when the walk reaches the Remote, also when its upstream no longer has the version. Members ranked above it still serve. The older version that the age gate serves in place of a too young one is refused in the same way, also when a hosted member ranked above rejected it. A tarball request whose package or file name is encoded twice answers `400` on Remote and Virtual repositories.

  Rejections and holds made earlier start to count with this release. A rejection can also come from an automatic scan: a scan with any finding rejects a version that is in a timed hold. To see what is affected, run:

  ```sql
  SELECT r.key, a.name, a.version, a.quarantine_status, a.quarantine_until
  FROM artifacts a JOIN repositories r ON r.id = a.repository_id
  WHERE r.repo_type = 'remote' AND r.format::text IN ('npm', 'yarn', 'pnpm', 'bower')
    AND NOT a.is_deleted AND a.quarantine_status IN ('rejected', 'quarantined')
    AND a.storage_key NOT LIKE 'proxy-cache/%';
  ```

  A rejection cannot be released. To allow such a version again, delete the stored copy from the Remote. A version published again upstream with other content stays refused until then. The package document still lists a refused version, so a range that resolves to it fails instead of falling back to an older one.

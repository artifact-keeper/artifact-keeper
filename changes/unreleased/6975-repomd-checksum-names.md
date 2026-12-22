---
section: Fixed
issues: [#6975]
risk: behavior-change
migration: none
affects: [rpm, virtual]
action_required: false
---
- **`dnf` no longer reports a checksum mismatch when RPM metadata is rebuilt while it is being read** (#6975). `repomd.xml` of hosted and virtual repositories now lists `<sha256>-primary.xml.gz` and the same for `filelists` and `other`, as `createrepo_c` does, and the previous revision's documents stay available until the next rebuild. The fixed names are still served. For virtual repositories and `repodata_mode: on_request`, the previous documents are held in memory by the replica that rendered them.
  A repository's stored metadata switches to these names at its next rebuild. Versions before 1.14.0 do not serve them: upgrade to 1.14.x first if `dnf` must keep working during a rolling upgrade. After a downgrade to a version before 1.14.0, rebuild the metadata of each changed repository (`POST /api/v1/repositories/<key>/rpm/repodata/rebuild`).

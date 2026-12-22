---
section: Fixed
issues: [#6975]
risk: behavior-change
migration: none
affects: [docker]
action_required: false
---
- **A rebuild of hosted RPM metadata no longer breaks a client that is halfway through reading it** (#6975). `repomd.xml` listed `primary.xml.gz`, `filelists.xml.gz` and `other.xml.gz` by fixed names, so a client that read `repomd.xml` just before a rebuild downloaded the next revision's documents and `dnf` failed with a checksum mismatch. `repomd.xml` now lists them as `<sha256>-primary.xml.gz` and so on, as `createrepo_c` does, and the previous revision's documents stay available until the next rebuild. The fixed names are still served. This covers hosted and virtual repositories; for virtual repositories and `repodata_mode: on_request`, the previous documents are held in memory by the replica that rendered them.
  A repository's stored metadata switches to the new names at its next rebuild. Older versions do not serve the new names: during a rolling upgrade, `dnf` can get a 404 from a replica that is not upgraded yet, and after a downgrade each changed repository needs a metadata rebuild (`POST /api/v1/repositories/<key>/rpm/repodata/rebuild`).

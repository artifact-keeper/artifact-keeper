---
section: Added
issues: [#6975]
risk: low
migration: none
affects: [rpm, virtual]
action_required: false
---
- **Hosted and virtual RPM repositories also serve their metadata documents by checksum** (#6975), as `repodata/<sha256>-primary.xml.gz` and the same for `filelists` and `other`, from the current or the previous revision. This prepares the fix for the checksum mismatch `dnf` reports when metadata is rebuilt while it is being read. `repomd.xml` still lists the fixed names in this release, so the mismatch can still happen: a replica of an older version does not serve the new names, and listing them now would fail `dnf` during a rolling upgrade. A later release will list them.

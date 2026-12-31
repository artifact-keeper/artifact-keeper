---
section: Fixed
issues: [#7622]
risk: none
migration: none
affects: [api]
action_required: false
---
- **A migration from Artifactory no longer stops at the first short page of the listing** (#7622). Artifactory can return fewer files than the requested page size while more follow, because it leaves out the files the migration account cannot read. The migration took such a page for the end and left out the rest of the repository, with nothing recorded as failed or skipped. Only an empty page ends the listing now, and the assessment counts the same way. The listing is also sorted, so files added or deleted in the source during a run no longer shift others past a page; Artifactory OSS cannot sort and is still listed unsorted. If you migrated a repository from Artifactory with an earlier release, compare the file counts and run the migration again: files that are already there are skipped. Contributed by @oleksandrk-gilat.

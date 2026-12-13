---
section: Fixed
issues: [#6805]
---
- **A backend restart no longer moves a Docker/OCI tag back to an old migrated manifest** (#6805). The startup reindex of migrated Docker/OCI manifests treated a migrated manifest as never indexed whenever no tag in the repository named its digest, and registered its tag with the same upsert a push uses. Once a push (or a newer import) moved a tag such as `latest` to a newer image, the old migrated manifest qualified again, and every restart pointed the tag back at it, so pulls of that tag silently got the old image. The repair now only inserts tags that are missing and never changes an existing one, even when a push overlaps it. A migrated manifest whose tag already names another image is left alone and counted as `candidates_superseded` in the `OCI migration reindex: complete` log. Migrated tags that are genuinely missing are still repaired.

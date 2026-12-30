---
section: Fixed
issues: [#6974]
risk: low
migration: online
affects: [maven, virtual]
action_required: false
---
- **A Maven deploy that overlaps a delete or another deploy no longer leaves `maven-metadata.xml` listing a deleted version or missing a deployed one** (#6974). A hosted repository served the `maven-metadata.xml` the deploy plugin uploaded, which the client builds from the index it read before its own deploy. A version deleted in between came back with the next deploy's upload and stayed listed, two parallel deploys left one version out for good, and a failed clear of the stored copy on delete kept the deleted version listed. Hosted repositories now always build the group/artifact index and a `-SNAPSHOT` version's index from the stored artifacts, as they already did when no copy was uploaded, and a Virtual's `-SNAPSHOT` merge reads its hosted members the same way. A deploy now drops the built index on every replica, as a delete does (#6606). A database error while building a `-SNAPSHOT` index answers 503 instead of 404. A stored copy is still served where nothing can be built: a group-level plugin-prefix document, and the index of an artifactId that starts with a digit, which the race can still reach.
  Files that a chunked or generic upload, or an import, of a release before 1.12.0 stored without their Maven coordinates would drop out of a built index, so migration 510 fills the coordinates in from the path. It runs once at startup in small steps, writes only the rows that lack them and took 8 s on a million files with none missing, 87 s with 100,000 missing.
  Trade-off: a version listed only in an uploaded index, with no artifact row behind it, is no longer listed, and a `-SNAPSHOT` deployed without timestamped file names (`uniqueVersion=false`) has no version index (Maven and Gradle then fetch the plain `-SNAPSHOT` file). A promotion into a Maven repository is listed within the 60 s lifetime of the built index. Contributed by @nicola-preda.

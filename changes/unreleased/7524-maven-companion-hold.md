---
section: Security
issues: [#7524]
risk: behavior-change
migration: none
affects: [maven, quarantine]
action_required: false
---
- **Older Maven companion files follow the hold of their version** (#7524, GHSA-2586-3fc2-jhgv). A `.pom`, `.module`, `-sources.jar` or checksum uploaded before the server recorded every file as its own artifact is served straight from storage. That path now applies the quarantine, the rejection and the scan policy of the version's main file, on the hosted route for every storage backend and on the virtual route for S3, GCS and Azure. The virtual route on a filesystem backend already did. In a SNAPSHOT directory a file follows the main file of its own build; if no file of that build has a record, the newest build decides, so such a file is refused while the newest build is on hold. A `maven-metadata.xml` is served as before.

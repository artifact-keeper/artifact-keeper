---
section: Fixed
issues: [#7429]
risk: low
migration: none
affects: [maven]
action_required: false
---
- **A generated `maven-metadata.xml` no longer depends on the order the database returns versions in** (#7429). Maven 3.9 compares some different version strings as equal (`1.0` and `1.0.0`, `2.0-GA` and `2.0-final`), and orders a few unusual mixes in a cycle. For those, a hosted repository took `<latest>`, `<release>` and the `<versions>` order from the row order of its query, which depends on the Postgres query plan and on the database collation. Versions are now put in text order before the Maven sort, so the same versions always give the same document. Age-gated listings of a remote repository use the same sort: when a version is withheld, versions Maven 3.9 compares as equal are now listed in text order instead of the upstream's order. Versions that Maven 3.9 orders strictly are not affected.

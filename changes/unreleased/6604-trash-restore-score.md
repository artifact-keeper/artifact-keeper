---
section: Fixed
issues: [#6604]
---
- **Restoring an artifact from the trash now recalculates its repository's security score** (#6604). Since #6322 a trashed artifact's findings are left out of the score, and deleting one recalculates it, but a restore did not: a restored artifact with findings stayed missing from the score (its critical and high counts and its grade) until a scan or another delete recalculated it. The restore now recalculates the score in the background, as the delete side does, and only for a repository that already has one.

---
section: Fixed
issues: [#6937]
---
- **Grype DB status reuses the last validation while the database file is unchanged.** (#6937) The status probe also has more time to read a cold database.

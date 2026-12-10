---
section: Fixed
issues: [#6989]
---
- **Downloading a file from a hosted PyPI repository no longer reads every artifact row of that repository** (#6989). The download found its file with a pattern no index can answer, so its cost grew with the size of the repository: on one million artifacts a download took 55 ms in the database and a request for a missing file 143 ms. It now uses the index the other filename lookups use and took about 0.01 ms on the same data. The same rows match as before.

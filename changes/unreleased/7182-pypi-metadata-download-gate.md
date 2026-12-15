---
section: Security
issues: [#7182]
---
- **PyPI metadata and indexes no longer expose distributions that are held in quarantine or rejected** (#7182, GHSA-jgxc-xr3r-4jch). Their core metadata was still served and the package index and JSON API still listed them although downloading them was refused; metadata requests are now refused the same way and such files are left out of the listings, so installers resolve among the files that can be downloaded.

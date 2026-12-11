---
section: Fixed
issues: [#6989]
---
- **PyPI file downloads use the existing artifact filename index** (#6989). Hosted repository lookups use an indexed suffix match, avoiding a scan of all live artifacts when the requested file is missing.

---
section: Fixed
issues: [#6930]
---
- **Hosted VS Code downloads now honor the requested target platform** (#6930). Gallery links and redirects keep the platform so clients receive the matching VSIX. If that build is absent, clients receive the universal build or a 404 when neither exists.

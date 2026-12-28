---
section: Changed
issues: [#7475, #6174]
---
- **Release binaries are built together with the release candidate** (#7475, #6174). They used to be built only after the version was tagged, so a failed build was found when the release was already public.

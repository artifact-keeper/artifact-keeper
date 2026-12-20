---
section: Security
issues: [#7367]
---
- **Curation no longer serves a package when its policy cannot be read** (#7367, GHSA-gpp5-vgr6-5fhf). When reading a proxy repository's curation settings or rules failed, the download was served without the block rules being applied; such a download is now refused with a retryable 503 until the policy can be read again.

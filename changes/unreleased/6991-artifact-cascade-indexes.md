---
section: Changed
issues: [#6991]
---
- **Artifact deletion uses indexes for three foreign-key cascades** (#6991). Hard deletes can find peer-cache entries, chunk availability and promotion approvals by artifact ID without scanning each child table.

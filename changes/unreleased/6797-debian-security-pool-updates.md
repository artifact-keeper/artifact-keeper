---
section: Fixed
issues: [#6797]
---
- **A Debian remote with a component filter serves the Debian security archive again** (#6797). The security archive keeps its packages under `pool/updates/{component}/`, so the pool route took `updates` as the component and refused every security package with a 404 whenever `components` was set. The filter now judges the component after `updates/`, and the download's checksum check (#2459 Tier B) looks the file up in that component's `Packages` index instead of a nonexistent `updates` one. A repository with a real component named `updates` is now gated on the segment below it, as `pool_file_index_component` already reads it.

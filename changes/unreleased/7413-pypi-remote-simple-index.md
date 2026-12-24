---
section: Fixed
issues: [#7413]
---
- **PyPI remote simple index now reflects the full upstream project listing when cached artifacts exist** (#7413). Remote/proxy repositories merge upstream simple-index entries with locally cached distributions instead of serving a cached-only subset, and direct-download cache misses no longer hide upstream versions from pip/uv resolution.

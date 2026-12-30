---
section: Fixed
issues: [#7413]
---
- **PyPI remote simple index now reflects the full upstream project listing when cached artifacts exist** (#7413). Remote/proxy repositories merge upstream simple-index entries with locally cached distributions instead of serving a cached-only subset, and direct-download cache misses no longer hide upstream versions from pip/uv resolution. Versions the age gate or the Package Age Policy withholds stay out of the merged index even when a file of them is cached, and while the upstream fails the cached files are listed.

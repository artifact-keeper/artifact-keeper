---
section: Security
issues: [#7188]
---
- **Lockfile parsing, environment SBOMs and environment lookups take time linear in the lockfile** (#7188, GHSA-pvhg-qq6c-fwj7). A crafted lockfile, for example one with many duplicate entries, could tie up backend CPU for minutes; this work now runs in linear time, off the request threads, with bounded concurrency and size limits.

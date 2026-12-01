---
section: Fixed
issues: [#6621]
---
- **A Cargo Remote or Virtual no longer answers 502 for a crate whose sparse-index file is over 8 MiB, such as `swc_core`** (#6621). Every read of an upstream sparse-index file (the Remote and Virtual index, the age gate and the `.crate` checksum lookup) was capped at the 8 MiB default metadata ceiling, so the index never loaded and nothing was cached, and the checksum lookup silently skipped verification. A file is still read at 8 MiB first, outside the buffered-metadata budget as before. Only a file past that is read again at the 128 MiB large-metadata ceiling, holding a reservation of that size on the shared budget (`AK_PROXY_METADATA_BUDGET_BYTES`) until the response is written, and it is not kept in the in-process index cache. Trade-off: a cold fetch of such a file contacts the upstream twice; once cached it is read once.

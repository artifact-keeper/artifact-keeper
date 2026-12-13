---
section: Fixed
issues: [#6918]
risk: low
affects: [npm, cargo, rubygems, pypi, conda_native, remote, scanning]
---
- **Proxied tarballs that carry a byte-identical second copy of a file are no longer refused with `423 scan_identity_unestablished`** (#6918). pnpm packs a package's `main` file twice, once under a `./` prefix (pnpm/pnpm#6193), and versions like `agent-base` 7.x, `https-proxy-agent` 7.x and `@rollup/pluginutils` 5.x are published that way. The duplicate path check (#5050) now lets a repeat through in a tar when every copy is a regular file with the same mode and the same SHA-256 and none is named by a pax or GNU long-name record, so the identity reader and the scan extractor read the same file. This applies to every tar the check walks (npm, crates, gems, sdists, conda `.tar.bz2`, ...). Copies that differ, links, repeats in a zip and repeats across a `.conda`'s payload tars are still refused. Contributed by @nicola-preda.

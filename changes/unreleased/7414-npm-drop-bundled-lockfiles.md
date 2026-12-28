---
section: Fixed
issues: [#7414]
affects: [npm]
---
- **A pinned npm tarball is no longer graded on lockfiles npm never installs from** (#7414). The npm proxy and upload scans graded every lockfile a tarball ships, so `uri-js@4.4.1` (a dependency of `ajv@6`) was refused under `fail_closed` for advisories in minimist, @babel/traverse and lodash listed in the `yarn.lock` of its own development dependencies. npm ignores a `package-lock.json` anywhere but the root project, and no npm client reads a dependency's `yarn.lock`, `pnpm-lock.yaml`, `bun.lock(b)` or another ecosystem's lockfile, so these are now removed from the scan workspace before the pin is written, as #6442 does for crates. `npm-shrinkwrap.json`, which npm honors for a dependency, stays graded, and a package that runs code at install time (a `preinstall`, `install` or `postinstall` script, or a `binding.gyp`), whose manifest cannot be matched to the pin, or whose archive could not be fully unpacked, keeps every lockfile graded. No shipped file is rewritten.

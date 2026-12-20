---
section: Fixed
issues: [#7358]
---
- **npm proxy scans no longer grade lockfiles a package tarball ships but npm never installs from** (#7358). A pinned npm tarball's `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml` and other ecosystems' lockfiles were graded as if they were the package's dependencies, so `uri-js@4.4.1` (only dependency `punycode`) was blocked on a `fail_closed` remote for advisories in the dev tree its `yarn.lock` records. They are now removed before scanning unless the package declares a `preinstall`, `install` or `postinstall` script or ships a `binding.gyp`. `npm-shrinkwrap.json`, which npm does install from, and bundled `node_modules` stay graded.

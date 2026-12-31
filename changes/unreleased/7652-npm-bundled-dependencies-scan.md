---
section: Fixed
issues: [#7652]
risk: behavior-change
migration: none
affects: [npm, scanning, remote]
action_required: false
---
- **An npm package that bundles dependencies is now graded on them too** (#7652). npm installs `bundleDependencies` from the tarball itself, but the CVE engine does not read a standalone `package.json`, so such a package was reported as `complete` with 0 findings whatever it bundled. The lockfile the scan generates for the package now also lists the name and version of every package in the tarball's `node_modules`, scoped and nested ones included. This applies to hosted uploads and to scan-on-proxy, so a proxied package can now be blocked for a vulnerable dependency it bundles. When a bundled package cannot be identified (its `package.json` is missing, invalid, larger than 1 MiB or has no valid name and version) or the tarball exceeds the limits (10,000 packages, 64 MiB of `package.json` files, 32 nested `node_modules`), the scan is stored as `partial`, and scan-on-proxy treats it like an archive that could not be fully unpacked: without a blocking finding the verdict is inconclusive, which `fail_closed` refuses. Results stored before the upgrade change when the package is scanned again.

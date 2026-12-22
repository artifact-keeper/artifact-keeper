---
section: Fixed
issues: [#7416]
risk: low
migration: none
affects: [npm, scanning]
action_required: false
---
- **A proxied npm package's `npm-shrinkwrap.json` is graded whatever its tarball's top-level directory is called** (#7416). npm installs the dependency versions a package pins in its shrinkwrap, so the proxy scan grades them with the package. It looked for the file only at the archive root and under `package/`, although npm accepts any top-level directory name and some publishers use the package's own name. The scan now looks in every top-level directory, so such a package can be reported, or refused by a scan policy, for a vulnerable version it pins.

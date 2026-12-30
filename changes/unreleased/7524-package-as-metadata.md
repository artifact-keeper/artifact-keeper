---
section: Security
issues: [#7524]
risk: behavior-change
migration: none
affects: [conda_native, debian, rpm, remote, virtual]
action_required: false
---
- **With scan-on-proxy, a package can no longer pass as repository metadata** (#7524). These were served without a scan, also under `fail_closed`: an RPM stored under `repodata/`, a Conda package or a Debian package under `dists/` whose ending is not in lowercase (`x.CONDA`, `x.DEB`), and a package path with a metadata name after it (`x.rpm/y.asc`). They now go through the scan gate. Real metadata is served as before, unless it lies in a directory that is itself named like a package, such as `foo.deb/`.

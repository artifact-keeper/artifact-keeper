---
section: Security
issues: [#7524]
risk: behavior-change
migration: none
affects: [pypi, cargo, conda_native, remote, virtual, scanning]
action_required: true
---
- **Files a PyPI, Cargo or Conda Remote stores as its own are scanned like the files it proxies** (#7524, GHSA-c8qw-c33j-6rgx). A Remote can hold files that were imported by a migration or replicated to it. With scan-on-proxy enabled these were served without the scan; they now get the same answer as a proxied file: `403` for a blocked verdict, `423` while a fail-closed scan has no result, and an `X-AK-Scan` header otherwise. The same holds for such a file, and for a wheel's `.metadata`, read through a PyPI Virtual. A PyPI file is scanned as the project and version its own metadata declares. If that cannot be read, the project and version recorded with the file count. A version outside PEP 440, such as `2004d`, is scanned as written. A stored file listed under another project than the requested one is not used, and the upstream answers instead.

  Before upgrading, note that under `fail_closed` an imported file with no verdict answers `423` until its first scan completes. It stays `423` for a file over the 200 MiB scan limit, for an archive with two entries at the same path, for a crate or Conda package whose own metadata does not match its name, and for a versioned PyPI file that was recorded without a project and has no readable metadata, or metadata that names another project than the requested one. Such a file has to be replaced with a correct one, or the Remote set to `fail_open`, which serves it with `X-AK-Scan: pending`.

  A PyPI file requested from a Remote under another project than the one its name belongs to answers `404`, and so does its `.metadata`, directly and through a Virtual, with or without scan-on-proxy (GHSA-c9jr-fpp4-f257). It is not scanned, and no verdict of the same bytes is used for it. Two kinds of old files are affected too: one that an upstream lists under a project its name does not spell, and a `.tar.gz` or `.zip` with more after its version, such as `foo-1.0.linux-x86_64.tar.gz`, `foo-1.0-src.tar.gz` or `foo-1-2.tar.gz`. A PyPI file name that still contains `%` after decoding is refused with `400` on a Remote or Virtual.

  The PyPI metadata reader now stops at the end of the headers. A README line such as `name: CI` no longer replaces the package's own name, on uploads too. Hosted scans also read the metadata of `.tar.bz2`, `.tar.xz` and `.tar` source distributions.

  In every format with this check, a stored file served before its verdict now carries `Cache-Control: no-store`.

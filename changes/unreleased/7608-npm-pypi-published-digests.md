---
section: Security
issues: [#7608]
risk: behavior-change
migration: none
affects: [npm, pypi, remote, virtual, scanning]
action_required: false
---
- **npm and PyPI downloads are now also checked against the published digest with scan-on-proxy and through npm Virtual repositories (GHSA-977m-v467-vjp6)** (#7608). A Remote repository without scan-on-proxy already kept a file out of its cache when the bytes did not match the npm `dist.integrity` (or `dist.shasum`) or the PyPI index `sha256`. With scan-on-proxy, and for npm through a Virtual repository, that check was missing, so a wrong file from an upstream or mirror could stay in the cache. With scan-on-proxy such a file is now refused with `502`, not scanned and not cached, as Cargo and Maven already do; a Virtual repository goes on to its next member and answers `404` when none has the file. An npm Virtual without scan-on-proxy still passes the file on, since npm checks the digest itself, but no longer caches it. If the packument is not in the cache when a Virtual fetches a tarball, it is requested once from that member, without delaying the download; a package that then has only a `shasum` is cached unchecked. An npm Virtual repository also no longer asks a scanning member a second time without the scan after the scanned download from it failed.

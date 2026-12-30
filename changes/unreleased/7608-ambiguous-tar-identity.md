---
section: Security
issues: [#7608]
risk: behavior-change
migration: none
affects: [npm, pypi, cargo, rubygems, conda_native, remote, scanning]
action_required: false
---
- **Scan-on-proxy no longer trusts a tar archive whose headers clients can read in more than one way (GHSA-hg6j-mjx8-m37q)** (#7608). Since 1.13.5 the scan extractor refuses such an archive, but the check that decides which package a proxied file is, and whether two of its files share a path, still read it with the ordinary tar reader. A crafted tarball could show that check one manifest and give npm, pip or another client a different one. The check now uses the same strict reader as the scan extractor and treats such a file like one with a repeated path: with `fail_closed` the download is refused with `423`, with `fail_open` it is served as not verified. The same check now also reads `.tar.xz` archives, which it skipped before. Archives written by ordinary packaging tools are not affected. Uploads to a hosted repository are read as before.

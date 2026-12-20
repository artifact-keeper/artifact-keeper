# Scan-on-proxy

Scan-on-proxy scans package bytes that a Remote repository fetches from its
upstream, and refuses to serve them when the scan finds vulnerabilities your
policy blocks. It works per repository and per format: the
[coverage table](#coverage) lists the formats whose proxy path runs the gate.
For any other format the setting is stored, but proxied downloads are served
unscanned.

`GET /api/v1/formats` reports the same information for each format handler as
`scan_on_proxy`: `enforced`, `accepted` (stored, not enforced) or `unsupported`
(a WASM plugin format). A unit test keeps the table below in step with that
capability, so a format cannot start or stop enforcing without this page
changing too.

## Turning it on

The settings live in the repository's scan configuration
(`GET`/`PUT /api/v1/repositories/{key}/security`):

| Field | Meaning |
| --- | --- |
| `scan_on_proxy` | Run the gate on this repository's proxied downloads. Off by default. |
| `proxy_scan_action` | `fail_open` (default), `fail_closed` or `record_only`. See [Actions](#actions). |
| `block_on_policy_violation` | Off (default): any finding blocks. On: only findings at or above `severity_threshold` block. |
| `severity_threshold` | `critical`, `high`, `medium`, `low` or `info`. Used only with `block_on_policy_violation`. |

A Virtual repository has its own scan configuration too. See
[Virtual repositories](#virtual-repositories).

## What the gate does

For each proxied package file of an enforced format:

1. The file is fetched buffered, cache-first, up to 200 MiB. A repeat pull is
   answered from the proxy cache with no upstream request.
2. The SHA-256 of the exact bytes is computed. Verdicts are keyed by this
   digest, never by name or URL.
3. The digest's stored verdict is looked up (see
   [Verdicts and freshness](#verdicts-and-freshness)). A reusable `vulnerable`
   verdict blocks at once and a reusable `clean` verdict serves at once, both
   without scanning again.
4. Otherwise the bytes are scanned, inline or in the background depending on
   the action, and the verdict is stored.
5. The download is recorded and the bytes are served with an `X-AK-Scan`
   header, or the pull is refused.

Responses:

| Outcome | Status | Body / header |
| --- | --- | --- |
| Clean | `200` | `X-AK-Scan: clean` |
| Served before a verdict exists (fail-open, record-only) | `200` | `X-AK-Scan: pending` |
| Vulnerable, record-only | `200` | `X-AK-Scan: recorded` |
| Vulnerable and blocked by the policy | `403` | `{"error": "scan_blocked", "file": ...}` |
| No conclusive verdict under fail-closed | `423` | `{"error": "scan_pending", "file": ...}`; retry later |
| Scan configuration unreadable (database fault) | `503` | Retry later; never served unscanned |
| Requested through the generic download route instead of the format route | `403` | `{"error": "scan_on_proxy_route_required", "file": ..., "handler": ...}`; see [The generic download route](#the-generic-download-route) |

**Identity.** The gate takes the package coordinate from the request (for
example the NuGet id and version in the URL) and checks it against the
package's own metadata (`.nuspec`, `Cargo.toml`, `package.json`,
`pom.properties`, ...). When they agree, the scan must actually grade that
coordinate before a clean verdict counts. When they do not agree, or the bytes
are not a readable package, the scan is inconclusive: these bytes are not what
they are served as. A `vulnerable` verdict on the bytes still blocks either
way.

**Duplicate entry paths.** A package archive in which two files share one path
(after `./` and empty path components are dropped), in the archive itself or,
for a conda `.conda`, across its payload tars, is inconclusive before any of
the checks above run. The metadata check reads one copy of a manifest and the
scan workspace unpacks the other, so neither can be vouched for. The one
exception is a tar (npm, crates, gems, sdists, conda `.tar.bz2`, ...) whose
copies of a path are all regular files with the same mode and the same bytes:
every reader gets the same file, whichever copy it takes. pnpm publishes the
`main` file twice this way, once under a `./` prefix (#6918). Copies that
differ in any way, links, and copies named by a pax or GNU long-name record
are still inconclusive, and so is any repeat in a zip or across a `.conda`'s
payload tars.

**Tar data past the end.** A tar that goes on after its first zero block, or
after a header that does not read, is inconclusive the same way. The metadata
check and the scan workspace stop there, while npm only stops at two zero
blocks in a row and skips a bad header, so it installs entries nothing
scanned. Published packages end in zero padding.

**Gzip members.** A gzip stream can hold several members one after the other,
and npm and pip decode all of them. The duplicate check, the metadata readers
and the scan workspace read every member too, under the same decompression
budget as a single one, so a file in a later member is scanned and a repeat
across members is caught. Zero bytes after the last member (up to 1 MiB) are
padding, which Python's gzip and Node's zlib skip; any other byte there, or a
longer run of zeros, is inconclusive like tar data past the end.

**Global pax headers.** A tar whose global pax header carries `path`,
`linkpath`, `size` or a `GNU.sparse.` record is inconclusive the same way.
pip's tarfile applies a global `path`, `linkpath` and `size` to every later
member (a global `path` puts them all on one name, and the last one wins), and
npm applies a global `linkpath`, while the metadata check and the scan
workspace ignore the header, so the client installs files nothing scanned. A
global `comment`, as `git archive` writes, is accepted.

**Packages the scanner does not catalog as themselves (conda).** For npm,
PyPI, RubyGems, Cargo, NuGet and Maven the scanner catalogs the package itself
(through the pin the gate writes, or the archive's own metadata), so a scan
that catalogs nothing graded nothing and is inconclusive. No bundled scanner
catalogs a conda package as a conda component: it catalogs what the package
installs (a `.dist-info`, a binary it recognises). A compiled library or a
data package (`tzdata`, `ca-certificates`) has nothing of that kind. For
`conda` and `conda_native`, a scan that ran to completion over the unpacked
archive and cataloged nothing is therefore graded on its findings: no
findings is a `clean` verdict, and a finding is `vulnerable` as usual. The
verdict is stored with `components_cataloged: 0` and reused like any other,
so `fail_closed` serves it inline and `fail_open` records it for the next
pull (#4594). The rule does not relax anything else:

- a scan that could not run (archive not unpackable, scanner error, timeout,
  over the byte cap) is still inconclusive;
- a package whose `info/index.json` disagrees with its file name is still
  withheld without a scan;
- a scan that cataloged a `name@version` other than the one in the file name
  is still inconclusive.

`generic` does not run the gate, so the rule does not apply to it. If it
adopts the gate, a generic file has no coordinate to pin and an empty catalog
is already graded on its findings.

**One decision per request.** Each enforced format derives the proxy-cache key
and the "is this a package the gate must see" decision from the same
normalized request path, so two spellings of one file (a trailing `/`, a
re-capitalised VS Code asset type) share one cache entry and one decision. A
path holding `?`, `#`, `;`, a control character or a stray `%` is always
treated as a package.

**Ambiguous proxied paths.** Two checks keep the upstream from answering for a
different file than the one classified and cached, each a `400` before any
upstream request:

- *What the client sent.* On the npm tarball, PyPI file and Cargo download
  routes, the VS Code gallery routes (asset, `vspackage`, legacy download),
  the generic download route's Remote arm, and (already before) the Maven,
  sbt and NuGet routes, a client path containing any `?`,
  `#`, `;`, `\`, a control character or a `%` that is not a valid `%XX`
  escape is refused. The format routes also refuse raw spaces; the generic
  route allows them, since stored file names may contain them.
- *The upstream path ProxyService builds.* Every relative upstream path a
  Remote fetch sends, for every format, is refused if its path part contains
  `#`, `;`, `\`, a control character, a stray `%` or a trailing space, or if
  a `?` starts an empty query or one containing `/`. Queries a handler
  appends itself (Ansible version pages, Conan search, OCI `tags/list`) pass.
  Absolute URLs a handler builds or takes from an upstream index (Helm,
  PyPI, npm, NuGet, the VS Code gallery) are not checked here; those
  handlers validate the client's segments themselves before building them.

Valid escapes (npm's scoped `%2F`) and Go's `!` case-escaping are unaffected.

**Unreadable configuration.** If a repository's scan configuration cannot be
read, the pull fails with a retryable `503` on every enforced format's Remote
arm, every Virtual walk and the generic download route. It is never treated
as "scanning off" (#4365).

## Actions

| `proxy_scan_action` | First pull of unknown bytes | Vulnerable | Inconclusive (over the byte cap, scan error, timeout, identity mismatch) |
| --- | --- | --- | --- |
| `fail_open` | Served with `X-AK-Scan: pending`, scanned in the background. The next pull of the same digest is gated. | `403` | Served, `pending` |
| `fail_closed` | Scanned inline before a byte is served. | `403` | `423`, never unscanned bytes |
| `record_only` | As `fail_open`. | Served with `X-AK-Scan: recorded`; the verdict and findings are still recorded | Served, `pending` |

`record_only` (migration 256) gives you visibility without enforcement: every
pull is scanned and recorded, and no pull is withheld. An object over the
200 MiB cap is never buffered. Under `fail_closed` it is `423`. Otherwise it
streams unscanned with `X-AK-Scan: pending`.

## Verdicts and freshness

Verdicts are stored per content digest in `proxy_scan_results` and shared
across repositories: identical bytes have identical vulnerabilities. They
survive proxy-cache eviction. A stored verdict is reused while both of these
hold:

- it is less than 30 days old, and
- the scanner version it was recorded with matches the live scanner version
  (a vulnerability-database update changes the version, so the bytes are
  scanned again against the new data).

If either version string is unknown, a `fail_open` or `record_only`
repository falls back to the 30-day window alone. A `fail_closed` repository
reuses a `clean` verdict only when both versions are known and equal;
otherwise it scans again, and an inconclusive result is `423`.

Each verdict also records `components_cataloged`: how many distinct
components the scanner cataloged when it graded the bytes (migration 287).
`GET /api/v1/repositories/{key}/security/proxy-scans` returns it on every
`clean` or `vulnerable` item. `0` means the verdict was graded on the file
contents only (see the conda rule above); `null` means the scanner reported no
catalog, or the verdict was recorded before 1.11.0.

## Virtual repositories

A Virtual repository walks its members in their configured priority order,
over the members the caller may read.

- A Remote member is scanned under the **stricter of two** policies: the
  Virtual's own scan configuration and the member's. Scanning is on if either
  side enables it. `fail_closed` beats `fail_open`, which beats `record_only`,
  and the severity gate is the stricter of the two.
- A hosted member, or a Remote member that does not scan, is served as before.
  A lower-priority Remote member never shadows a hosted copy.
- A scanning member's `403`, `409` (quarantine hold) or `423` is its verdict
  on bytes it holds, and ends the walk. Any other failure (`404`, an upstream
  error, a `502` checksum mismatch) moves on to the next member.
- If the members' scan configuration cannot be read, the pull fails with a
  retryable `503` instead of serving unscanned.
- On the generic routes that serve a member's bytes (`download/*path` and
  `artifacts/*path`), a Virtual repository refuses with `403` when
  a Remote member the caller may read would scan under the stricter-of-two
  rule. See [The generic download route](#the-generic-download-route).

## The generic download route

`GET /api/v1/repositories/{key}/download/*path` serves any repository's files,
and the web UI's download button and file viewer use it. The same handler also
answers on `/general/{key}/*path`. It has no per-format request identity to run
the gate against, so for an enforced format it does not proxy while scanning
is on (#4442):

- A Remote repository with `scan_on_proxy` on refuses every file it would
  fetch from its proxy cache or upstream: `403` with
  `{"error": "scan_on_proxy_route_required", "file": ..., "handler": ...}`.
  `handler` is the format handler whose route serves the file through the
  gate, for example `npm` (`/npm/{key}/...`) or `maven` (`/maven/{key}/...`,
  for Gradle too). Two handlers are mounted under another name: `sbt` serves
  `/ivy/{key}/...` and `oci` serves `/v2/...`.
- The refusal applies under every `proxy_scan_action`, `record_only`
  included, and to every path, metadata included. That is stricter than the
  Maven route, which serves POMs, `.xml` metadata and checksums unscanned.
  It applies to `HEAD` as well, so a `HEAD` can neither confirm an upstream
  file nor cost an upstream request.
- A Virtual repository refuses the same way when a Remote member the caller
  may read scans under the stricter-of-two rule. This also covers
  `GET /api/v1/repositories/{key}/artifacts/*path`, which serves a Virtual
  member's bytes through the same member walk. A hosted member that owns the
  exact path is still served.
- If the `scan_on_proxy` flag cannot be read, the route answers `503` instead
  of serving unscanned.

Files stored in the repository itself (an `artifacts` row) are still served
from storage behind the repository's download gate. Formats that do not
enforce scan-on-proxy, and repositories with it off, are unaffected.

## Coverage

`enforced`: the format's Remote and Virtual download paths run the gate on the
files listed. `accepted`: the setting is stored and proxied downloads are
served unscanned. WASM plugin formats are `unsupported` (not applicable): they
have no core proxy path to gate.

<!-- coverage-table:start -->
| Handler | Repository formats | Scan-on-proxy | What is gated |
| --- | --- | --- | --- |
| `maven` | `maven`, `gradle` | enforced | Every proxied file on the Maven route except POMs, `.xml` metadata, Gradle `.module` files, checksums, signatures and `-sources`/`-javadoc` jars. Only `.jar`/`.war`/`.ear` carry an identity pin. |
| `npm` | `npm`, `yarn`, `bower`, `pnpm` | enforced | Package tarballs, Remote and Virtual. |
| `pypi` | `pypi`, `poetry`, `jupyter` | enforced | Package files (wheels and sdists), Remote and Virtual. |
| `nuget` | `nuget`, `chocolatey`, `powershell` | enforced | `.nupkg` downloads on the V3 flat container and the V2 `package/{id}/{version}` route, Remote and Virtual. The `.nuspec` manifest passes unscanned; against a V2 upstream, which has no separate manifest, the flat container answers only the `.nupkg` itself. |
| `go` | `go` | accepted | |
| `rubygems` | `rubygems` | accepted | |
| `oci` | `docker`, `podman`, `buildx`, `oras`, `wasm_oci`, `helm_oci` | enforced | Image manifests: the whole image (config and layers) is scanned, and blob pulls re-check the verdict of the image they belong to. Remote and Virtual. |
| `helm` | `helm` | accepted | |
| `rpm` | `rpm` | accepted | |
| `debian` | `debian` | accepted | |
| `conan` | `conan` | accepted | |
| `cargo` | `cargo` | enforced | `.crate` downloads, Remote and Virtual. |
| `generic` | `generic`, `github`, `mise`, `aqua` | accepted | |
| `conda` | `conda` | enforced | `.conda` and `.tar.bz2` package downloads, Remote and Virtual, including the `/t/<token>/` URL forms. A `.sigs` attestation sidecar follows its package: a stored verdict that blocks the package refuses the sidecar too. Channel indexes (repodata in every encoding, channeldata, shards) are not gated. |
| `terraform` | `terraform`, `opentofu` | accepted | |
| `alpine` | `alpine` | accepted | |
| `conda_native` | `conda_native` | enforced | As `conda` (the same route). |
| `composer` | `composer` | accepted | |
| `hex` | `hex` | accepted | |
| `cocoapods` | `cocoapods` | accepted | |
| `swift` | `swift` | accepted | |
| `pub` | `pub` | accepted | |
| `sbt` | `sbt` | enforced | As `maven`, on the Ivy route. |
| `chef` | `chef` | accepted | |
| `puppet` | `puppet` | accepted | |
| `ansible` | `ansible` | accepted | |
| `gitlfs` | `gitlfs` | accepted | |
| `vscode` | `vscode` | enforced | Extension packages: the gallery download (Remote) and the legacy `.vsix` route (Remote and Virtual). Gallery asset types are matched ignoring case; only display metadata (manifest, details, changelog, license, icons, `.vsixmanifest`, signature, language-pack translations) streams unscanned, and any other asset type is `404` while scanning is on. |
| `jetbrains` | `jetbrains` | accepted | |
| `huggingface` | `huggingface` | accepted | |
| `mlmodel` | `mlmodel` | accepted | |
| `cran` | `cran` | accepted | |
| `vagrant` | `vagrant` | accepted | |
| `opkg` | `opkg` | accepted | |
| `p2` | `p2` | accepted | |
| `bazel` | `bazel` | accepted | |
| `protobuf` | `protobuf` | accepted | |
| `incus` | `incus`, `lxc` | accepted | |
| `pacman` | `pacman` | accepted | |
<!-- coverage-table:end -->

## Hosted operating-system packages

The CVE engine grades a Debian, RPM or Alpine package only against the
advisories of one distribution release. This release line has no way to
establish a release for a hosted package, so it cannot grade one. Grading
arrives with 1.12, where the package's own metadata or a per-repository
distribution setting names the release. Here the scan records that nothing
was graded (GHSA-x3mh-8r9w-7f29):

| Where | Files, by name | Recorded | `block_unscanned` |
|-------|----------------|----------|-------------------|
| Hosted Debian repository | `.deb`, `.udeb`, `.ddeb` | `partial`, or `not_cataloged` when nothing was cataloged, with the reason "the distribution release of this operating-system package could not be established ..." | refuses (`os_release_unknown`) |
| Hosted RPM repository | `.rpm` | same | refuses |
| Hosted Alpine repository | `.apk` | same | refuses |
| `generic`, `github`, `mise`, `aqua` | `.deb`, `.udeb`, `.ddeb`, `.rpm`, `.apk` | a zero-finding scan is `partial`, "named as an operating-system package in a repository with no distribution release ..." | does not refuse |
| Any other format | `.deb`, `.udeb`, `.ddeb`, `.rpm` | same as the row above | does not refuse |

Recognition is by file name on this release line. An `.apk` outside Alpine
repositories and the generic family is taken for an Android package and
scanned as any other file.

What follows from a refused scan:

- `block_unscanned` refuses the download and the promotion. With it on, every
  new upload of a package to a hosted repository of its own format is refused
  as soon as it is scanned. The two remedies are to turn `block_unscanned` off
  for that repository or to upgrade to 1.12. The reason text names
  `PUT /api/v1/repositories/{key}/security/os-release`, which exists from 1.12
  on; the text is the same on both lines so that an upgraded database keeps
  refusing the package until it is graded.
- A promotion rule with `max_cve_severity` refuses it.
- A quality gate with `min_security_score` refuses it, and so it does a
  package in the two "does not refuse" rows. The package's health score leaves
  security out the next time it is recalculated; with no other component
  scored it is 0.
- A rescan cannot grade it either. Forced or not, it runs again and records
  another `partial` row with the same reason. A rescan that fails does not
  make the package a scanned one: every gate reads the scanner's last
  completed scan.
- The scan is never reused for another artifact holding the same bytes, and
  the package never takes over another artifact's scan.

What this does not cover on this release line:

- **The repository score.** There is no grade status here, and the
  repository score counts only failed and `not_cataloged` scans. A hosted
  Debian, RPM or Alpine repository whose packages are all `partial` and
  ungraded can still read `A`/100. The score says nothing about those
  packages.
- **`block_unscanned` off.** A zero-finding ungraded package then passes
  `max_severity` and the promotion CVE thresholds (a promotion policy's
  severity limits; a promotion rule's `max_cve_severity` does refuse it), as
  it has no findings to count. Only `block_unscanned` and a quality gate's
  `min_security_score` refuse it.
- **`min_health_score`.** It reads the stored health score and does not
  refuse a package for being ungraded.
- **Remote repositories.** Debian, RPM, Alpine and generic are `accepted`
  formats in the table above: proxied packages are served unscanned, as
  before. A rescan of a cached one
  (`POST /api/v1/repositories/{key}/security/proxy-scans/rescan`) used to run
  the engine with no release and could record `clean`. It now answers `503`
  `RESCAN_SCAN_FAILED` without scanning, spends no cooldown, and leaves the
  stored verdict as it is. That holds for `.deb`, `.udeb`, `.ddeb` in a
  Debian Remote, `.rpm` in an RPM one, `.apk` in an Alpine one, and `.deb`,
  `.udeb`, `.ddeb`, `.rpm` in the generic family, by name. A `clean` verdict
  recorded for such a package by an earlier rescan stays in the proxy-scans
  listing; nothing on this line serves or refuses these formats on it.
- **`artifacts` rows in a Remote.** A Debian, RPM or Alpine Remote can hold
  rows of its own from an import or from replication. They are scanned only
  when someone asks, and then they are treated as hosted packages are.

At upgrade, migration 483 marks the existing zero-finding scans of these files
`partial`, by extension, with the reason "scanned before operating-system
packages were graded against a distribution release; rescan to grade it" (or
the generic one outside the three formats). `block_unscanned` does not refuse
either reason, so the upgrade takes nothing offline. On this line a rescan does
not grade such a package: in a hosted Debian, RPM or Alpine repository it
replaces the mark with the refused reason. A quality gate with
`min_security_score` refuses marked packages that have a health score from the
moment of upgrade.

Migration 483 is the same file, under the same number, as on 1.12 and later.
A database that has run it upgrades only to a release that contains it:
1.12.9 or later on the 1.12 line, 1.13.3 or later on the 1.13 line, or a later
release.

## Known gaps

- **Cache commit before the verdict.** The buffered fetch commits upstream
  bytes to the proxy cache before the gate decides. A route that does not
  re-check the verdict can then serve them warm (#4514; see the design note
  [proxy-cache-commit-after-gate.md](proxy-cache-commit-after-gate.md)). The generic download
  route refuses before it reads the cache for a repository that scans on
  proxy. A non-scanning Remote member of a scanning Virtual is still subject
  to this gap: bytes the Virtual refused can be served warm by addressing the
  member directly, on its format route or on the generic route.
- **Maven-layout archives other than `.jar`/`.war`/`.ear`** (`.aar`,
  `.hpi`/`.jpi`, `.nbm`, `.jmod`, `.rar`, `.zip`) are scanned as raw files,
  not unpacked, and carry no identity pin.
- **NuGet package rows in a Remote repository.** A Remote NuGet repository
  can hold `artifacts` rows of its own (from before proxied content stopped
  being recorded as rows, from replication, or from a publish into the
  remote). A row whose blob is present is served from storage without the
  gate. If the blob has gone missing:
  - and the row records a SHA-256, the re-fetched bytes are held to that
    digest instead of being scanned, and a stored `vulnerable` verdict for
    that digest refuses the pull (`403`);
  - and the row records no digest, the re-fetch goes through the gate.
- **Conda packages graded on file contents.** A conda package the scanner
  catalogs nothing for is graded on its findings alone and recorded with
  `components_cataloged: 0` (#4594). A clean result there means the scanner
  read the unpacked files and matched no advisory; there was no component
  identity to look up, so a vulnerable library the scanner does not recognise
  is not found. The proxy-scans view shows the `0` so these verdicts can be
  told apart from component-graded ones.
- **Conda packages cataloged under a different name.** When the scanner does
  catalog something for a conda package but not the `name@version` in the
  file name (a binary it recognises under its upstream name or version), the
  scan is still inconclusive: `423` under `fail_closed`, served `pending`
  (and not recorded) under `fail_open`.
- **Conda `.sigs` sidecars** follow the stored verdict of their package's
  cached bytes. Before the package has been pulled through the repository
  there is nothing to follow and the sidecar is served.
- **NuGet symbols packages** (`.snupkg`) are scanned without an identity pin:
  they hold `.pdb` files and no package identity the engine grades, so a
  vulnerable verdict blocks them but a missing pin does not withhold them.

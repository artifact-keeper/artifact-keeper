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

### License policies

For package downloads that use the scan-on-proxy gate, enabled license
policies apply to both new and cached content. The gate checks the scanner's
package inventory for the SHA-256 of the response against current global,
Remote and applicable Virtual policies, including nested Virtuals. Changing
a policy takes effect on the next gated request without a vulnerability
rescan. A blocking decision on any applicable policy wins.

Use `record_only` for vulnerability findings if you want to enforce only
license restrictions. To withhold the first download until scanning finishes,
use `fail_closed`. With asynchronous scanning, evidence can be missing on
the first request. Set `allow_unknown` to false on a blocking policy to
refuse missing licenses, incomplete inventories and licenses outside a
nonempty allowlist. Explicit denials still apply with `allow_unknown` on.
The shared SPDX evaluator checks compound declarations, including
`MIT OR GPL-3.0-only` when GPL-3.0-only is prohibited.

A `warn` rule logs a warning. A `block` violation returns HTTP 403 with
`license_blocked` and a reason. License refusals appear in
`PROXY_SCAN_BLOCKED` audit details with a `license_reason`. Repeated denials
are grouped by reason. For oversized files refused before hashing, the
event identifies the requested path and the digest is null. An unavailable
policy store returns 503. These rules do not enable scanning on repositories
with scanning off or add coverage for unsupported formats. Before upgrading,
review existing enabled policies, especially global rules.

Migration 522 adds a license snapshot to each new scan verdict. A rescan
replaces this snapshot in the same write as the verdict. The historical
SBOM inventory can retain older packages and is never used to authorize
a download. After upgrading all replicas, rescan cached verdicts produced
by older servers. With a blocking policy, a legacy verdict or a snapshot
from a different scan returns HTTP 503 until a new scan completes.

### Instance lock

An instance administrator can hold a repository's proxy scan policy
centrally (#4363, migration 300). Any `PUT .../security` by an instance
administrator locks the policy unless the body says `"instance_locked": false`,
which hands it back to the repository's administrators. The lock is shown as
`instance_locked` on `GET .../security` and on `GET /api/v1/security/configs`.

While the lock is on, a repository administrator can still tighten the proxy
scan policy but gets `403` (and nothing is written) for any change that
weakens it:

- turning `scan_on_proxy` off;
- moving `proxy_scan_action` towards `record_only` (`fail_closed` to
  `fail_open`, or either to `record_only`);
- loosening the severity gate: turning `block_on_policy_violation` on (from
  "any finding blocks") or raising `severity_threshold` (for example `high`
  to `critical`).

A repository administrator who sends `instance_locked` at all gets `403`.
`scan_enabled` and `scan_on_upload` are not governed by the lock. Existing
configurations start unlocked. During a rolling upgrade a replica still on
1.11 does not know the lock and accepts any write a repository administrator
makes; finish the upgrade before relying on it.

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
   the action, and the verdict is stored. With the durable scan queue on, a
   worker scans them: see [The durable scan queue](#the-durable-scan-queue).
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
| Scan still queued or running under fail-closed, npm tarball and Cargo download routes | `503` | The same `scan_pending` body with `Retry-After: 5`; see [Clients that do not retry a `423`](#clients-that-do-not-retry-a-423) |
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

**Embedded build POMs (Maven).** A Maven-built JAR embeds the POM it was
built from at `META-INF/maven/<groupId>/<artifactId>/pom.xml`. That POM
declares what the JAR was built against (`provided` and `test` scope
included), not only what it ships. Grype has not graded those declarations
since #5340. By default the Trivy filesystem scan still does, so the default
is unchanged. Set `TRIVY_IGNORE_EMBEDDED_POM_DECLARATIONS=true` (opt-in,
default `false`) to stop the Trivy filesystem scan grading dependencies that
are only *declared* in a JAR's embedded build POM, which removes false
positives such as #6233's. What the archive ships is then graded from the
`pom.properties` of the archive and of each component bundled in it. Even
when enabled, the Trivy scan keeps a build POM in two cases, because Trivy
does not open nested JARs and the POM may be the only thing that names a
bundled library:
- a POM with no `pom.properties` beside it;
- any archive that bundles JVM archives: a `.war` or `.ear`, a `WEB-INF/lib`
  or `BOOT-INF/lib` directory, or a nested `.jar`, `.war`, `.ear`, `.aar`,
  `.hpi` or `.jpi` anywhere in it.

The setting applies to every Trivy filesystem scan, on uploads as well as
proxy pulls. See [Known gaps](#known-gaps) for what it misses when enabled.

**Archive formats graded on their contents (Go, Composer, Conan, CocoaPods, Swift).** The gate
takes the coordinate from the request and checks it against the archive
first, as for every format: a Go module zip must hold only
`{module}@{version}/` entries and its `go.mod` (when it has one) must declare
that module; a Composer dist's own `composer.json` (at the archive root, or
under the one top-level directory a VCS zipball wraps it in) must name the
requested package, and a `version` it declares must be the requested one;
a CocoaPods pod archive's own `{name}.podspec.json` (at the root or one
directory down) must declare the requested name and version; a Conan
archive carries no coordinate of its own, so it must only be a readable
gzipped tar, and a Swift source archive must be a readable zip with a
`Package.swift` at the root or under its one top-level directory (the
registry's `scope.name` appears nowhere in the archive). Bytes that fail that check, or are not a readable archive of that kind, are
inconclusive and are not scanned, so no verdict is recorded for them:
`423` under `fail_closed`, served `pending` under `fail_open` and
`record_only`.

The bundled engine does not catalog a module zip, a dist archive or a Conan
archive as itself. For Go, Composer and Conan the gate therefore pins the
requested coordinate, as it does for npm or Cargo: the scan workspace gets a
one-line `go.mod` that requires `{module} {version}`, a `composer.lock`
naming the requested package and version, or a `conan.lock` requiring the
requested `name/version` (#4952). The engine grades that coordinate itself
(an advisory against `golang.org/x/text v0.3.0`, pulled as its own module
zip, blocks it), and it must catalog it before a `clean` verdict counts.
A coordinate the pin file cannot carry exactly (a space, a quote, a newline)
is inconclusive and not scanned.

The archive is still graded on what it contains too: a `composer.lock` or
`installed.json` shipped in a dist, a `conanfile.txt` or `conan.lock` in a
recipe's sources, a binary in a package, a vendored package of any ecosystem
the engine recognises. A Go module zip is the exception for dependency files
(#7574): its `go.mod`, `go.sum`, any other ecosystem's lockfile or manifest and
its `.github` YAML files are removed from the scan workspace first. A `require`
line names a minimum version, not a package the zip ships. The consumer's build
selects the version of each module, and the zip of that version is graded on
its own coordinate when it is pulled through the Remote. A module zip is still
graded on its own coordinate and on the binaries and archives it bundles. CocoaPods
and Swift have no pin and are graded on their contents alone: a scan that ran
to completion and found nothing is `clean`, recorded with how many components
were cataloged (often `0`) and reused like any other verdict. See
[Known gaps](#known-gaps).

**Pub.** A Pub archive's root `pubspec.yaml` must declare the requested
name and version, or the archive is inconclusive and not scanned. The
bundled engine catalogs a `pubspec.yaml` as the package it declares, so an
archive that agrees is graded as that package version.

**Operating-system packages (Debian, RPM, Alpine).** A Debian, RPM or Alpine
package is graded by the scanner only against the advisory feed of one
distribution release (`debian:12`, `ubuntu:22.04`, `rhel:9`, `alpine:3.19`),
and a lone package file names none. The gate therefore checks the package
against the request, determines the release, and writes a synthetic installed
system into the scan workspace: an `etc/os-release` naming the release, plus,
for Debian, a one-entry `var/lib/dpkg/status` built from the package's own
`control`, and for Alpine a one-entry `lib/apk/db/installed` built from its
own `.PKGINFO` (the scanner reads an RPM's own header). The package is graded
as itself, through its source package too (`libssl3` is graded as `openssl`,
and so is Alpine's `libcrypto3` through its `origin`).

- *Identity.* A `.deb`'s own `control` must name the package, version (a pool
  file name carries no epoch) and architecture of the requested file name; an
  `.rpm`'s own header must name its name, version, release and architecture;
  an `.apk`'s own `.PKGINFO` must name exactly the requested
  `{pkgname}-{pkgver}.apk`, for the requested architecture or `noarch`.
  Bytes that disagree, that are not a readable package, or whose metadata can
  be read in more than one way (two `control.tar` members, two `control`
  entries, two `.PKGINFO` entries, a field or an RPM header tag given twice)
  are inconclusive and not scanned.
- *Release, Debian.* The release the remote's own cached `Release` /
  `InRelease` names (`Origin` Debian or Ubuntu, then `Version` or
  `Codename`), for the suite whose `Packages` index lists the file. The
  remote's `Release` and index are cached by any `apt update` through it, and
  an index a cached `Release` names is fetched and verified against it when no
  client has fetched it. A file no such index lists, or whose suite's `Release`
  is not cached, is graded on the release its version names (`+deb12u1`,
  `~bpo12+1`, the rightmost marker when there are several), and is otherwise
  inconclusive: another suite's release is never used. When a Debian suite and
  the version's marker name different releases (`+deb11u1` in a Debian 12
  suite), the package is inconclusive; a marker on an Ubuntu or derivative
  package is not compared.
- *Release, RPM.* The dist tag in the package's release: `el9` / `el9_2` is
  RHEL 9 (RHEL rebuilds such as Rocky, AlmaLinux and Oracle Linux are graded
  against the RHEL feed, as the scanner itself grades them), `fc40` Fedora 40,
  `amzn2023` Amazon Linux 2023.
- *Release, Alpine.* The requested branch: `v3.19` is Alpine 3.19, `edge`
  is edge. A branch such as `latest-stable` names no fixed release.
- A release is used only when the bundled vulnerability database has an
  advisory feed for it (Debian 7 to 14, the Ubuntu releases from 12.04,
  RHEL 5 to 10, Fedora, Amazon Linux 2 and 2023, Alpine 3.2 to 3.24 and
  edge): the scanner matches nothing on a release it has no feed for, which
  would read as clean.
- A package for which no release the scanner has a feed for can be
  determined is inconclusive and not scanned: `423` under `fail_closed`,
  served `pending` under `fail_open` and `record_only`. See
  [Known gaps](#known-gaps).
- *Debian `Packages` digest.* When a cached `Packages` index records the
  file's SHA-256 (#2459), bytes that do not match it are evicted from the
  proxy cache and refused with `502` before the gate, as before for the
  unscanned path.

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
  route allows them, since stored file names may contain them. Since
  1.12.0 the same check runs on every Remote and Virtual route of Go,
  RubyGems, Composer, Pub, Conan, CocoaPods, Swift, Debian (pool, `dists/`
  and flat layouts), RPM (`/packages/` and the catch-all, metadata
  included) and Alpine.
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

## Seeing what was blocked

- `GET /api/v1/security/dashboard` returns `proxy_blocked`: the distinct
  proxied digests that a repository's proxy scan gate refuses right now.
  `policy_violations_blocked` keeps its meaning (hosted rejections plus these).
- `GET /api/v1/security/proxy-blocked` lists them across repositories:
  repository, cached path, digest, highest severity and counts, CVE ids (most
  severe first, at most 20), and when the verdict was recorded. Query:
  `repository`, `min_severity`, `page`, `per_page`. Instance administrators
  with an unrestricted credential only. An item is listed only where that
  repository's own settings refuse it: a record-only repository, or one whose
  threshold is above the verdict, does not list content it serves. Like the
  gate, a verdict older than the 30-day window is not listed (the next pull
  scans the bytes again).
- `GET /api/v1/admin/holds/policy-blocks` shows the same proxied content next
  to the hosted artifacts a scan policy refuses (see
  [download holds](download-holds.md)).
- Each refused pull writes a `PROXY_SCAN_BLOCKED` audit entry with the
  principal, client IP, repository, path, available digest and verdict.
  [Audit events](../audit-events.md#proxy-scan-refusals) describes how
  repeated refusals are grouped by reason.

The refusals answered outside the shared gate from a stored verdict write the
same entry and count in `ak_proxy_scan_verdicts_total` the same way: a conda
`.sigs` attestation sidecar of a blocked package (the entry names the sidecar
and the package's digest), the NuGet digest-pinned row repair, and an OCI blob
pull of a blocked image (the entry names `<image>@<blob digest>`). OCI
manifest pulls go through the shared gate. A Docker schema1 manifest refused
under scan-on-proxy has no verdict and writes no entry.

## Previewing enforcement

`record_only` refuses nothing, so the three views above are empty under it.
To see what enforcement would refuse (#5232):

- `GET /api/v1/security/proxy-blocked?would_block=true` applies each
  repository's severity gate to its recorded verdicts whatever its current
  action, using the same check the gate uses. The access rule and the
  `repository`, `min_severity`, `page` and `per_page` parameters are those of
  the list above. Each item also carries the repository's `proxy_scan_action`,
  so what is refused today can be told from what `record_only` still serves.
- `GET /api/v1/security/dashboard` returns `proxy_would_block`: the distinct
  digests behind that list across repositories. It includes `proxy_blocked`,
  and it is not added to `proxy_blocked` or `policy_violations_blocked`.

Without `would_block` the list and its response are unchanged, and
`policy-blocks` is not affected.

The gate applied is the one enforcement would apply, which is not always the
threshold on the settings page: with `block_on_policy_violation` off, any
finding refuses, so a `low` verdict is listed under a `high` threshold. A
`vulnerable` verdict with no recorded severity is always listed. A format whose
proxy path runs no gate, and a repository with `scan_on_proxy` off, list
nothing.

### Files with no usable verdict

These are never listed, because there is nothing to grade, but they are where
`fail_closed` differs from the list. The response counts them in
`would_block_summary`, in distinct digests:

| Field | Which cached digests | Under `fail_closed`, on the next pull |
| --- | --- | --- |
| `would_block_digests` | Those behind the listed items | `403` |
| `no_verdict` | No verdict recorded: not pulled since scanning was enabled, or the scan did not finish | Scanned inline |
| `stale_verdict` | Verdict older than the 30-day window | Scanned inline |
| `clean_graded_nothing` | `clean`, no findings, no component cataloged, no pin | Scanned inline |

An inline scan decides there and then: served if clean or below the threshold,
`403` if the gate refuses the result, and `423` if the scan is inconclusive (no
scanner, over the 200 MiB cap, over the time budget) or what the bytes are
served as cannot be established. `record_only` and `fail_open` serve all three
kinds. So these counts are the pulls that will wait on a scan after the switch
and may be refused, not a count of refusals. A large `no_verdict` is a reason to
pull or rescan before enforcing.

The counts cover the catalog the `proxy-scans` summary reads, where the same
files show as `not_scanned`: cached index documents and npm packuments are left
out, but a file the format serves without gating it, such as a Maven POM or a
Debian `Release`, is counted although `fail_closed` serves it anyway. Read them
as an upper bound. They ignore `min_severity`.

The preview reads stored verdicts only, as `proxy_blocked` does. A pull can
still come out differently when the CVE database has advanced since the verdict
(the bytes are scanned again), when a format reuses a verdict only for the
coordinate it was graded as (Go, Composer, Conan, Debian, RPM, Alpine), and on
a Virtual route, where the stricter of the two repositories' policies applies
and each repository here is judged on its own settings.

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

### When scans queue

A first install asks for many never-seen files at once, and only
`MAX_CONCURRENT_SCAN_EXTRACTIONS` scans (default 4, shared with upload scans)
run at a time, so most of them queue. A repository whose scans are the only
ones waiting uses all of them. While other repositories' scans wait too, each
repository queues at most `MAX_CONCURRENT_SCAN_EXTRACTIONS_PER_TENANT` (default
half, rounded up) for the shared slots, so one busy repository cannot starve
the others. A file scan runs in a task of its own and requests wait on it:

| Limit | Value | What happens at the limit |
| --- | --- | --- |
| A `fail_closed` request waiting for its scan to start | 60 seconds, `AK_PROXY_SCAN_QUEUE_WAIT_SECS` | `423 scan_pending`. The scan keeps its place in the queue. |
| A `fail_closed` request waiting for a running scan | 30 seconds from when the scan started, or from when the request arrived if that is later | `423 scan_pending`. The scan keeps running. |
| Any `fail_closed` wait | Three quarters of `GLOBAL_REQUEST_TIMEOUT_SECS` after the request arrived, including the time spent fetching the file (90 seconds at the default of 120) | `423 scan_pending`, in place of the router's `503`. The scan carries on as above. |
| A queued `fail_closed` scan with no request waiting on it | 30 seconds after the last request went, whether it was refused or hung up | The scan leaves the queue without running. The next pull starts it again. |
| A running scan, with or without a request waiting | 120 seconds | The scan is killed and the file has no verdict. The next pull scans it again. |
| Writing a scan's verdict, and then its inventory and CVE detail | 30 seconds each | A verdict not written in time is inconclusive. Detail not written in time is left out, and the verdict stands. |

A scan's permit is free once it has run, before any of those writes, and waiting
requests are answered once the verdict row is written.

The scans waiting and the requests waiting on them are limited too, because each
holds memory or a router slot:

| Limit | Overall | Per repository |
| --- | --- | --- |
| Scans in flight, queued and running | 4,096 | 1,024 |
| Bytes held in memory | 1 GiB, `AK_PROXY_SCAN_QUEUE_BUDGET_BYTES` (never below 400 MiB) | Half of the overall value |
| Requests waiting | | 256, and 16 on any one scan |

The bytes count each file being scanned and the separate copy held by a request
that joined a scan. A file or request past one of these limits gets no scan for
now: `423` under `fail_closed`, served `pending` otherwise, with no verdict until
a later pull finds room. Each one counts in
[`ak_proxy_scan_queue_refused_total`](../operations/detection-metrics.md#proxy-scans),
labelled with the limit, and one dropped from the queue counts in
`ak_proxy_scan_abandoned_total`.

A `423 scan_pending` therefore means what its body says: retry shortly. A retry
to the same backend while the scan runs joins it, and one after the scan ends gets
its verdict: the file is served, or `403` if the verdict blocks it. A
`fail_closed` repository still serves no byte without a verdict. If another verdict
is recorded for the same bytes while a scan runs, the scan replaces it only when it
found something at least as severe (more severe, if only this scan could not read the
whole archive), or when that verdict does not block. Otherwise
that verdict stands, and requests waiting on the scan get `423`, then that verdict on
their retry. Two scans that say the same both count.

#### Clients that do not retry a `423`

npm retries a `503` but not a `423`, and Cargo fails the build on a `423`
while it retries a `503` (`net.retry`). The npm tarball routes
(`/npm/{key}/{package}/-/{file}`, scoped or not, Remote and Virtual) and the
Cargo download route (`/cargo/{key}/api/v1/crates/{name}/{version}/download`,
Remote and Virtual, #7261) answer `503` with `Retry-After: 5` and the same
`scan_pending` body when the refusal is one a retry resolves:

| Why the request was refused | npm tarball and Cargo download routes | Every other route |
| --- | --- | --- |
| The scan was still queued or running at one of the limits above, or there was no room to start it | `503`, `Retry-After: 5` | `423` |
| No scanner, a scan that failed, a file over the 200 MiB cap | `423` | `423` |
| What the bytes are served as cannot be established | `423` (`scan_identity_unestablished`) | `423` |

The gate is the same either way: no byte is served without a verdict, and a
verdict that blocks is `403` on the retry. npm asks three times in all with its
default settings (`fetch-retries` 2), 10 seconds after the first refusal and 60
seconds after the second, and each attempt waits on the scan as above. The
first retry arrives while a queued scan still has its place. An install that is
refused three times fails with `503`, not `423`.

These responses are `5xx`, so they count in whatever watches the server error
rate; the gate's own metrics still label them `inconclusive` / `locked`. All
other routes keep the `423`. When the client is another Artifact Keeper
instance with a Remote pointing here, its upstream circuit counts the `503` as
a failure (`CallOutcome::of_status`), where a `423` counted as a success, so a
run of pending scans can open that instance's circuit for this upstream.

The table of scans belongs to one backend process:

- A retry that reaches another replica starts a second scan there. The one
  that finishes second compares its verdict with the first one's, as described above:
  it answers with its own verdict, or with `423` when the first one is stricter.
- A restart loses whatever was queued or running, and the next pull starts it
  again. Scans do not hold up a shutdown; a request still waiting on one does, for
  as long as its wait lasts, as any in-flight request does.

Under `fail_open` and `record_only` the response does not wait for any of this, so
an install can finish well before its verdicts do. Those scans are not dropped from
the queue. A file past the limits has no verdict until a later pull, so check
`ak_proxy_scan_queue_refused_total` after a first install of more than 1,024 unique
files, which is the likely way to reach them.

One repository cannot take the whole table, but this is not fair sharing. Two
repositories at their byte limit fill the overall limit, and a repository's backlog
makes that repository's own new files wait: a large `record_only` install can make a
`fail_closed` pull from the same repository wait, and get `423` past the limits
above. How fast a backlog drains depends on the scan permits, which are shared
with upload scans.

Image manifests are not part of this: a manifest scan runs on its request with a
budget of 120 seconds, and its wait for a permit counts against that budget.

### Timeouts in front of the gate

A `fail_closed` request can wait up to 90 seconds with no bytes on the wire, so
what sits in front of the backend needs to allow for it:

| In front of the backend | Default | What happens past it |
| --- | --- | --- |
| nginx, ingress-nginx `proxy_read_timeout` | 60 s | The client gets `504`. The scan carries on for the retry. |
| npm `fetch-timeout` | 300 s | No effect at these limits. npm retries a `504`, and the `503` its tarball routes answer for a scan still in flight, but not a `423`. |
| pip `--timeout` | 15 s | pip retries, joining the scan. |
| cargo `http.timeout` | 30 s | cargo retries, joining the scan. |
| apt `Acquire::http::Timeout` | 120 s | No effect at these limits. |

To keep the `423`, set the proxy's read timeout above 90 seconds on the package
routes, or lower `AK_PROXY_SCAN_QUEUE_WAIT_SECS` so that the wait plus the 30-second
budget fits inside it. A lower wait refuses more of a first install on a small host;
see [the OCI timeouts page](../operations/oci-reverse-proxy-timeouts.md) for how to
set the timeout on each proxy.

## The durable scan queue

The in-flight table above belongs to one backend process: a restart loses what
it holds, a retry on another replica scans again, and the CVE engine runs on the
pods that serve requests. `SCAN_QUEUE_ENABLED=true` (default `false`) moves
proxy file scans, `POST /api/v1/security/scan` and `scan_on_upload` to a
`scan_queue` table in Postgres instead. A worker claims a job, scans it and records the verdict, and a
job outlives the pod that queued it. Left off, nothing on this page changes.

A job carries a reference to the proxy-cached object (repository, cache path,
digest, and the identity the request asserted), never the bytes, so a backlog
costs rows rather than memory.

- **`fail_open` and `record_only`** serve at once with `X-AK-Scan: pending` and
  queue the scan. The fresh fill is written to the proxy cache before the gate,
  so the worker can read it back.
- **`fail_closed`**, for bytes already in the proxy cache whose verdict is
  missing, expired or graded by an older scanner, queues the scan at a higher
  priority and waits for its verdict as long as it would wait on the in-flight
  table: `AK_PROXY_SCAN_QUEUE_WAIT_SECS` plus the 30-second budget, and never
  past three quarters of `GLOBAL_REQUEST_TIMEOUT_SECS`. The wait holds a task,
  not a scan permit. Past it the pull is `423`, and the job goes on for the
  retry. It only takes a verdict recorded after the one the gate refused, for
  this request's coordinate, with the freshness rule applied again.
- A `fail_closed` fresh fill is not in the proxy cache until the gate serves
  it, so it goes through the in-flight table as above, as does a pull whose
  cached object is missing or holds other bytes.
- OCI image scans, rescans that must catalog a component, OS packages (whose
  release context a job does not carry) and a Remote's own stored rows are not
  queued either: none is one cached object a job can reference with everything
  the scan needs.
- Nor is an empty body (the proxy cache never stores one) or one over the scan
  cap (a worker refuses it unread). Both take the in-flight table, as with the
  queue off
- **`scan_on_upload`** queues a job at the hosted priority instead of scanning
  in the process that took the upload. A pushed OCI manifest is one
  `hosted_image` job per repository and manifest digest: pushing the same
  manifest again, or under another tag, while the job is pending adds no second
  job, and the worker scans every manifest row in the repository with that
  digest, with the scanner adapter's image scan and grype as before. Every other
  format is one `hosted_upload` job per artifact. An upload or push that arrives
  while its job is running marks the job to run once more when it finishes. If
  the job cannot be queued, the scan runs in-process.
- A job is tried three times with backoff. A worker that dies mid-scan loses its
  claim when the lease lapses, and the attempt counts. A completed job is
  deleted, since the verdict row is the record. A job that failed for good is
  kept for seven days so its error can be read.

`GET /api/v1/admin/security/scan-queue` (admin only, and refused to a
repository-scoped token, since it lists every repository's jobs) lists the outstanding jobs
and the depth per kind and state.

**Claim order.** A worker claims a `fail_closed` pull's job first, since a
client is parked on it. Hosted scans (`scan_on_upload`, pushed images and
`POST /api/v1/security/scan`) come next, ahead of the `fail_open` and
`record_only` backfill, so a burst of cold proxy fetches does not hold back
upload verdicts. Backfill ages: a backfill job is claimed as though it were a
hosted job queued `SCAN_QUEUE_BACKFILL_AGING_SECS` (default `600`) after it, so
it still goes ahead of any hosted scan queued more than that later, and a steady
stream of uploads cannot starve it either. `0` claims hosted and backfill jobs
in plain age order. The window bounds the head start, not an upload's wait:
once a backlog is older than the window, uploads queue behind the part of it
queued more than the window before them, so a backlog that keeps growing still
needs more worker slots. Rescans come after everything else. Each kind's
`ak_scan_queue_oldest_pending_seconds` shows how long its oldest due job has
waited, per `priority_band`: `client_waiting`, `hosted`, `backfill`, `legacy`
(a hosted scan 1.12.0 queued below the backfill, claimed as hosted) and
`rescan` (rescans and proxy re-grades).
`POST /api/v1/security/scan` with a `repository_id` and
`POST /api/v1/admin/rescan-for-inventory` queue one job per artifact, so
with the queue on no hosted scan runs in the process that took the request.

**Running the worker separately.** With the queue on, `SCAN_WORKER_ENABLED`
(default `true`) has each instance drain it. In a multi-replica deployment set
it `false` on the API pods and run the same image with it on as a scan worker.
The worker has to read what an API pod wrote: object storage, or a filesystem
volume both can mount. `SCAN_WORKER_CONCURRENCY` sets how many jobs one worker
runs at once and defaults to 4, or `MAX_CONCURRENT_SCAN_EXTRACTIONS` if that is
lower. Each job takes
an extraction permit, so raise the two together. `SCAN_WORKER_TRIVY_ADAPTER_URL`
gives the scans a worker runs their own scanner-adapter URL in place of
`TRIVY_ADAPTER_URL`, so a worker pod can use an adapter running next to it while
the API pods keep the Service URL. It is read only with the queue and the worker
on. Only the URL changes: the worker's adapter client sends the same credentials
as the API pods' (for example a `TRIVY_ADAPTER_TOKEN`, where set), so the
adapter next to the worker must accept them.

**Scanners that never return.** A queued job has a 600 s budget. Each scanner
in it stops when the budget runs out: its `scan_results` row is recorded
`failed` with "scanner <name> was stopped at the end of the queued scan job's
600s budget", and the job goes back to the queue for another attempt, like a
job whose scanner engine was unavailable. The scanners of one job share that
budget, so two that hang cannot run longer than one. `SCANNER_PROCESS_TIMEOUT_SECS`
(unset by default, no limit of its own) also limits each local `grype` or
`trivy` process, in queued and in-process scans alike: past it the process is
killed and its row recorded `failed`, and a queued job is retried. Set it
above the longest scan you expect to finish. Scans through the scanner adapter
are not affected by it; the adapter client keeps its own budgets.

Without the queue, the stuck-scan janitor (`STUCK_SCAN_THRESHOLD_SECS`, default
1800) marks a hung scan's rows `failed` but never stops the hung `grype`. On
such pods, set `SCANNER_PROCESS_TIMEOUT_SECS` to match `STUCK_SCAN_THRESHOLD_SECS`
(1800 by default), or lower, such as `900`, if your slowest scans finish well
inside that. A retried on-demand scan reuses its rows: between
attempts they read `failed`, and during the retry `running` with the error
"retrying after a failed attempt: ...". Either way they still count as that
failure, so a `block_on_fail` policy holds the artifact until a retry that
succeeds completes the rows and releases the hold.

**Rescans after a vulnerability-database update.** `SCAN_RESCAN_MAX_PER_DAY`
(default `0`, off) has the worker look every 15 minutes for stored artifacts
whose latest completed scan used an older database build than the one the
scanner reports now: Grype's from `grype db status`, or for a scanner that
reports its database only with a scan (the scanner adapter's Trivy), the newest
build a scan recorded. Each scan type's last-known build is kept in
`scan_vuln_db_builds`, so a quiet spell with no scans does not hide it. A build
never moves backwards there; to forget one (for example after rolling a
scanner's database back on purpose), delete its row,
`DELETE FROM scan_vuln_db_builds WHERE scan_type = 'grype';`, and the next pass
records the build the scanner reports now. Proxy scan verdicts keep their own
record of builds (`proxy_scan_db_versions`, see
[After a vulnerability-database update](#after-a-vulnerability-database-update));
the rollback procedure for those is described there. A latest scan with no recorded build
counts as older. Each such content digest, in a repository with scanning on,
becomes one `rescan` job at the lowest priority, below hosted scans, so every
other job is claimed first. The worker scans the digest once, with the scanners
that have a vulnerability database, and gives every artifact row in this
instance that holds it the fresh result (at most 1000 rows a job, newest first;
in practice only the empty file's digest is that common); the earlier results
stay. The copy follows the usual reuse rules, so a fresh result that cataloged
nothing (`not_cataloged`, for example a package the CVE engine found no
components in) is not copied: every row holding that digest is scanned on its
own, as two uploads of those bytes would be. Rescans hold at most half a worker's `SCAN_WORKER_CONCURRENCY` slots (one
on a single-slot worker), and the selection runs beside the claim loop, never in
it. Most recently downloaded digests go first, at most
`SCAN_RESCAN_MAX_PER_DAY` a day across all workers, and each digest once per
database build, whether or not its rescan succeeded. Pending rescans and the
oldest one's age are `ak_scan_queue_depth{kind="rescan",state="pending"}` and
`ak_scan_queue_oldest_pending_seconds{kind="rescan"}`. A rescan asks the scanner
adapter for its background band: `"priority": "background"` in an image scan
request and `X-Scan-Priority: background` on a filesystem upload. Other scans
send neither, and an adapter without that band ignores both and scans as usual.

**API pods without grype.** A backend without `grype` on its `PATH` never
starts it: a scan that needs grype fails (never clean). Stored verdicts are
compared against the CVE scanner versions of the live scan workers: each
worker records its own on every sweep (`scan_worker_scanner_versions`), a
verdict graded by any live worker is reused, and a version no worker reported
for two minutes stops counting (with every worker down, the TTL alone decides,
as for an unknown version). Run the API pods without grype and
`SCAN_WORKER_ENABLED=false`, and the workers with it. The proxy scans the queue
cannot carry (listed above) still run in the API process and fail closed there,
and a `fail_open` OCI pull is served `pending` and never scanned, so keep grype
on the API pods while repositories need those. At startup the backend logs an
error when grype is missing and the queue is off, or when it is missing on a
worker.

Every instance with the queue on, worker or not, publishes
`ak_scan_queue_depth{kind,priority_band,state}`,
`ak_scan_queue_oldest_pending_seconds{kind,priority_band}` and
`ak_scan_queue_consumers`, so they keep reporting with the workers scaled to
zero. The worker publishes `ak_scan_queue_wait_seconds{kind,priority_band}`,
`ak_scan_worker_slots_in_flight`, `ak_scan_worker_slots_capacity`,
`ak_scan_jobs_total` and `ak_scan_job_duration_seconds`. Depth with no
consumers means nothing drains the queue, depth with the slots at capacity
means add workers. Every instance reads the same table, so take `max()` of the
depth, oldest-pending and consumers gauges across pods, never `sum()`, then
add up the bands: `sum by (kind) (max by (kind, priority_band) (ak_scan_queue_depth{state="pending"}))`.
The slots are per pod and do add up, and the wait and duration histograms
export buckets, so `histogram_quantile()` works across workers.

`ak_scans_in_flight{scanner}` counts the scanner runs in progress on each
instance, on every scan path (queued, in-process, proxy pulls, repository and
admin rescans), labelled by scan type (`grype`, `dependency`, `image`,
`filesystem`, `incus`, `openscap` and so on). It is per pod, so `sum()` it. A
scan waiting for the Trivy scanner adapter to become ready counts while it
waits. To wake a scanner adapter scaled to zero, use pending depth above zero
or `increase(ak_scanner_health_check_failures_total{scanner="trivy"}[1m]) > 0`,
which counts every failed readiness attempt on image and filesystem scans.
`sum(ak_scans_in_flight{scanner=~"image|filesystem|incus"}) > 0` works for
this only when `SCANNER_ADAPTER_READY_TIMEOUT_SECS` is longer than the scrape
interval: the default gate gives up after three attempts, at most about 16 s,
often between two scrapes.
A scan type that never ran on an instance has no series, so a `sum()` over it
returns nothing rather than 0; add `or vector(0)` where an autoscaler (KEDA,
for one) needs a number.

## Verdicts and freshness

Verdicts are stored per content digest in `proxy_scan_results` and shared
across repositories: identical bytes have identical vulnerabilities. They
survive proxy-cache eviction. A stored verdict is reused while both of these
hold:

- it is less than 30 days old, and
- the scanner version it was recorded with matches the live scanner version
  (a vulnerability-database update changes the version, so the bytes are
  scanned again against the new data), apart from the database-update grace
  below.

If either version string is unknown, a `fail_open` or `record_only`
repository falls back to the 30-day window alone. A `fail_closed` repository
reuses a `clean` verdict only when both versions are known and equal (or
covered by its opted-in grace); otherwise it scans again, and an inconclusive result is
`423`.

### After a vulnerability-database update

The version string carries the database build (`grype-0.120.1+db-2026-11-10`),
so a database update used to make every stored verdict stale at once. The next
pull of every cached package was scanned again, all together: on the request
path under `fail_closed` (the client waited for it or got a `423`), or as a
queued scan under `fail_open`.

Since 1.13.0 the instance applies a **database-update grace**. For a window
after it first sees a new database build, a verdict that the same scanner
binary graded against the previous build still decides the pull. A `clean`
verdict serves (`X-AK-Scan: clean`) and a `vulnerable` one blocks. The window
depends on the repository's action:

| Action | Setting | Default | Ceiling |
|---|---|---|---|
| `fail_open`, `record_only` | `PROXY_SCAN_DB_GRACE_HOURS` | `6` | `72` |
| `fail_closed` | `PROXY_SCAN_DB_GRACE_HOURS_FAIL_CLOSED` | `0` (off) | `24` |

`0` turns the grace off for those actions. A larger value is clamped to the
ceiling, with a warning in the log. Under `fail_open` and `record_only` a pull
decided by a `clean` verdict is served either way, so for it the grace only
changes how the pull is labelled and when the scan runs. A pull decided by a
`vulnerable` verdict from the previous build is **refused** (`403` under
`fail_open`) for the window, where before the update made it `pending` and it
was served while the new scan ran: an availability change in the safe
direction. Under `fail_closed` it is an **opt-in trade**: within the
window, a pull can be served clean from a verdict made before the new database
added an advisory. Opt in only if that exposure (at most the window, on top of
the time a database build already takes to reach you) is acceptable.

A `vulnerable` verdict also keeps blocking for the whole window, even when the
new database would grade the bytes clean (a withdrawn advisory). This
paragraph and the performance note below come from nicola-preda's #6307.

Performance note: with the `fail_closed` default of `0`, each database update
still re-scans every cached package of a `fail_closed` repository on its next
pull, as before 1.13.0. That is the thundering herd this grace exists to
avoid, so plan scan capacity for it, or opt in.

A pull that the grace decides also re-grades the bytes in the background,
against the new build:

- With the [durable scan queue](#the-durable-scan-queue) on, the re-grade is a
  `proxy_file` job at priority 5. It is claimed after every other job, within
  the worker's rescan slots (half of `SCAN_WORKER_CONCURRENCY`), and it asks
  the scanner adapter for its background band. A pull that does wait for the
  same bytes raises the job as usual.
- Otherwise the re-grade runs in the serving process, at most two at a time
  (fixed), from the bytes the pull holds when a slot is free. With both slots
  busy, a cached file waits its turn in a backlog of up to 10,000 (fixed).
  Each waiting entry holds a reference to the cached object, not its bytes,
  which are read when it runs. An image or an OS package cannot wait that
  way, so with no slot free its re-grade is `deferred` and a later pull asks
  again.

Each process asks for a digest's re-grade at most once every ten minutes
(fixed). The re-grade reads the cached object, or the bytes already in hand,
and never the upstream. It records its verdict against the live build, so the
next pull is decided by that verdict. Only what is pulled is re-graded, so the
most-pulled packages go first in practice, and the work uses spare scan
capacity.

**The re-grade is best effort; the window is the bound.** A re-grade can be
deferred, dropped by a full backlog, lost on a restart, or fail (for example
when the cached object is gone). Then the verdict keeps deciding pulls until
the window ends, and a later pull asks again. Two rules decide what happens
when the window ends:

- A digest whose re-grade is still queued, in the scan queue or in the
  process's backlog, keeps the grace for at most one more window. A backlog
  then drains instead of falling back to scans on the request path all at
  once.
- Everything else behaves exactly as before the grace existed.

Watch the backlog against the window with
`ak_proxy_scan_regrade_backlog_oldest_seconds{where="queue"|"in_process"}` and
`ak_proxy_scan_db_grace_window_seconds{action_class="serving"|"fail_closed"}`.
For example, alert on

```promql
max(ak_proxy_scan_regrade_backlog_oldest_seconds)
  > 0.5 * max(ak_proxy_scan_db_grace_window_seconds)
```

The worker, or the serving process, also logs a warning once the oldest
re-grade has waited half the window. `ak_proxy_scan_regrades_total{outcome}`
counts re-grades by outcome: `queued` (a queue job), `started` (in process,
running or waiting its turn) and `deferred` (no slot free for an image or OS
package).

The grace never covers:

- a scanner binary upgrade (`grype-0.119.0` to `grype-0.120.1`), which is
  scanned again on the next pull, as before;
- a verdict older than the newest build of the same binary that this fleet
  recorded below the live one. "Newest" is by build date, not by when the
  build was recorded, so a replica pinned to an old database cannot widen the
  grace;
- a build string that is not a `YYYY-MM-DD` date, or an unknown version on
  either side.

The window starts when the fleet first saw the build, recorded in
`proxy_scan_db_versions` (migration 401) and measured on the database's clock,
so a restart or a new replica does not reopen it. As a result, a replica that
installs the new database more than the window after the first sighting gets
no grace for it.

A verdict graded against a **newer** build than the live one is reused while
the fleet first saw that build within the pull's own action window: up to
`PROXY_SCAN_DB_GRACE_HOURS` for `fail_open` and `record_only`, and up to
`PROXY_SCAN_DB_GRACE_HOURS_FAIL_CLOSED` for `fail_closed`. At the defaults, a
`fail_closed` pull therefore re-scans such a verdict exactly as before 1.13.0. This happens when one replica
updates before another, or during a rolling upgrade. Before, the replica with
the older build re-scanned it, and the next replica re-scanned it back. The
trust is bounded so that a build that was rolled back stops counting.

**Rolling back a database build.** If a build grades wrongly (for example it
misses an advisory and grades a vulnerable package clean) and you roll back
to the previous build, the replicas on the older build keep trusting the bad
build's verdicts until its trust window ends: the pull's action window after
the fleet first saw the build (`fail_closed` at its default of `0` never
trusts it). To stop that at once, and to re-scan everything the bad build
graded on its next pull, purge its verdicts and its record, **once every
replica has left the bad build**. A replica still on it re-records the build
with a new first sighting, which would start a fresh trust window, and keeps
writing verdicts graded by it:

```sql
DELETE FROM proxy_scan_results WHERE scanner_version = 'grype-0.120.1+db-2026-11-20';
DELETE FROM proxy_scan_db_versions WHERE scanner_version = 'grype-0.120.1+db-2026-11-20';
```

Each process reloads its record within a minute, and the fast paths' verdict
memo within 30 seconds. Deleting a verdict makes the next pull of those bytes
scan them again (under `fail_closed` inline, as for a first pull). It is not a
waiver: a vulnerable package graded vulnerable again is blocked again.

With the `fail_closed` grace on, the presigned-redirect fast paths
([below](#proxy-cache-fast-paths)) do not redirect a `clean` verdict that only
the grace vouches for. That pull reads the body through the buffered gate
instead, which queues the re-grade. The cost is one buffered read per such
pull, of a body at most the scan cap, until the digest is re-graded. After
that, the redirect is used again. `fail_open` fast paths are unaffected.

A verdict also records the coordinate it was graded as (`pin_identity`,
migration 301). For most formats the bytes name that coordinate themselves (an
npm tarball's `package.json`, a crate's `Cargo.toml`), so one verdict per
digest is enough. Go, Composer, Conan, Debian, RPM and Alpine are graded as
the coordinate the REQUEST names, which the bytes need not carry: a Composer
dist usually declares no version, a Conan archive names no reference, and an
OS package is graded against the release its repository names. For those
formats a stored verdict is reused only when it was graded as the coordinate
being requested. A verdict graded as another version, reference or release,
or a `clean` one graded without a coordinate (the rescan endpoint), is not
reused, and the bytes are scanned again as for a first pull; a `vulnerable`
verdict graded without a coordinate still blocks. A pull whose identity
cannot be established (for example an OS package whose release cannot be
determined) never inherits a `clean` verdict graded as another coordinate or
graded without one, and is still refused by a stored `vulnerable` one
(#4952).

The rescan endpoint grades a Debian, RPM or Alpine package on the release its
stored verdict was graded on, else the release its own metadata names (the Debian
version marker, the RPM dist tag) or, for Alpine, the branch in its cache path.
With no release it is inconclusive (`RESCAN_REQUEST_PINNED`): the engine is not run
and the stored verdict, if there is one, stands. That covers every `.deb`, `.udeb`,
`.ddeb`, `.rpm` and `.apk` path in a Debian, RPM or Alpine Remote, and in a Remote of
another format the files that really are such a package (verdicts are shared by
digest); an Android `.apk` in a `generic` or Maven Remote is rescanned as any other
file. An unpinned `clean` never replaces a blocking verdict graded as a request-pinned
coordinate: an operating-system package of a release, or a Go, Composer or Conan
coordinate. For the other formats (npm, PyPI, Cargo and the rest) a rescan's `clean`
replaces a blocking verdict when it cataloged at least as many components as any
earlier scan of the same bytes.

A Go module zip in a Go Remote is rescanned as the `module@version` its cache path
names, prepared exactly as for a pull, so its own `go.mod` requirements are not
graded and a rescan can clear a verdict that counted them (#7574). When the zip is
not that module version, the rescan is inconclusive (`RESCAN_REQUEST_PINNED`) and
the engine is not run. A Go module zip cached by a Remote of another format is still
rescanned as an ordinary file.

**Hosted operating-system packages.** An upload to a hosted Debian, RPM or Alpine
repository is graded on a release from one of these, in this order:

1. What the package names: a Debian version marker at the very end of the revision
   (`+deb12u1`, `~bpo12+1`, not when the version or control file names another
   distribution), or the RPM dist tag. For Alpine, the branch the upload named with
   `X-Alpine-Branch`. `edge` names nothing here, since an upload with no branch
   lands on it.
2. The repository's distribution setting:
   `PUT /api/v1/repositories/{key}/security/os-release`
   `{"os_release": "debian:12"}`. It is audited, and limited to releases the bundled
   scanner has a feed for (`ubuntu:24.04`, `rhel:9`, `alpine:3.22`, `alpine:edge`, and
   so on). A repository administrator can set it, except while the repository's scan
   policy is instance-locked, or to a release past its end of ordinary support or not
   yet released (Debian 11 and Debian 14, for example, on the release's published end
   dates): those need an instance administrator whose token is not restricted to
   particular repositories.

Where both exist and differ, or a Debian setting meets a package naming another
distribution, the package is not graded. An Ubuntu setting is more trusting, because
Ubuntu carries versions it synced from Debian: a Debian marker does not disagree with
it, so a Debian package in such a repository is graded on the Ubuntu feed. Only a
version naming another Ubuntu release (`ubuntu0.22.04.1`, `~22.04.1`) disagrees.

A package with no release at all is not graded either. Its scan is recorded `partial`
with a reason that names the setting to fix, the repository's grade status shows it,
and a policy with `block_unscanned` refuses the download with `403`, saying the
package has no usable distribution release. A promotion rule with `max_cve_severity`
refuses it the same way. A rescan that fails does not lift the refusal: it stands
until a scan by the same scanner completes and grades the package. The record of a graded package says where
its release came from (`scan_completeness_reason`). That source is the uploader's
claim or an administrator's setting, not something the scanner can check. A repository
holding two suites has one setting, so an unmarked package from the other suite is
graded on the wrong release without warning: keep suites in separate repositories.

A promoted package carries a scan only if that scan graded it and, when the target
repository has a distribution setting, graded it on that release. Otherwise the target
sees it as unscanned.

Most Debian packages carry no release marker (about 92% of bookworm main), so a
hosted Debian repository needs the setting. To roll this out on an existing
repository:

1. Set the distribution with the `PUT` above.
2. Turn `block_unscanned` off, and rescan: `POST /api/v1/security/scan` with
   `{"repository_id": "...", "bypass_dedup": true}` (instance administrators only, with
   a token not restricted to particular repositories). The rescan runs in the
   background. Without `bypass_dedup` a package can stay "no usable release": the
   rescan may reuse another artifact's scan of the same bytes, and the copy keeps
   that scan's completion time, which can be older than the row it should replace.
   The refusal is per scanner: a package stays refused while any scanner's last
   completed scan could not grade it, including a scanner since removed from the
   configuration or one a database-update rescan does not run. A full rescan with
   `bypass_dedup` clears it once every scanner that left such a row has graded the
   package; for a scanner that no longer runs, upload the package again.
3. Read `GET /api/v1/repositories/{key}/security/os-release` until `rescan_pending`
   and `scans_running` are both 0. `rescan_pending` counts the artifacts that rescan has
   not finished, including those it has not reached; it stays above 0 if the rescan died,
   so ask for another. Only then read the rest: `would_refuse` is everything
   `block_unscanned` would refuse, `os_release_unusable` (no usable release) plus
   `not_scanned` (no completed scan). `not_regraded` counts packages whose latest scan
   predates grading, and `graded_on_another_release` those graded on a release other
   than the setting. Both clear with a rescan.
4. When `would_refuse` is what you expect, turn `block_unscanned` back on. The
   rescan also grades these packages, so `max_severity` may now refuse ones with
   real findings.

**What the upgrade changes before anyone rescans.** Migration 483 marks the existing
zero-finding scans of these files `partial`. The marked rows are refused by no download
policy, but three things change without a rescan:

- A quality gate with `min_security_score` refuses the promotion of a marked package
  that has a health score, from the moment of upgrade: a security score only subtracts
  for findings, so an ungraded package would otherwise read 100. Its health score
  stops counting the repository's security score the next time it is recalculated
  (a rescan, or a quality check), not at upgrade. RPM and Alpine uploads
  run no quality checks, so they have no health score and a quality gate has nothing to
  evaluate for them; `block_unscanned` and `max_severity` still apply.
- The repository's stored score is left as it is, and is recalculated after the next
  scan in the repository (any scanned upload, or the rescan above). One `partial`
  artifact then makes the whole repository `incomplete`, and every quality gate or
  promotion rule with `accepted_grade_status: rated` (the default for ones created on
  1.12 or later) refuses promotions from it, unrelated artifacts included, until the
  packages are graded.
- With `block_unscanned` already on, a new upload that names no release, into a
  repository with no distribution setting, is refused as soon as it is scanned. Set the
  distribution before the upgrade's first uploads. Rescanning with `block_unscanned` on
  refuses every package with no release straight away for the same reason.

With `SCAN_RESCAN_MAX_PER_DAY` above 0 (off by default) the marked rows are rescanned
without anyone asking, after the next vulnerability-database update: in a repository
with no distribution setting they then read "no usable release", and `block_unscanned`
refuses them.

A `.deb`, `.rpm` or `.apk` in a repository of any other format is not graded and
not refused by a download policy for that: such a repository has no distribution.
Its scan is recorded `partial` and says so. In a `generic`, `github`, `mise` or
`aqua` repository the file is matched by its extension, so an Android `.apk` is
included. In every other format (Maven, PyPI and the rest) the scan reads the
bytes: only a file that is such a package is recorded `partial`, and one that only
has the name, or whose bytes do not read as a package, is scanned as any other
file. For a real package this does not clear with a rescan: the repository stays
`incomplete` and a `min_security_score` gate keeps refusing the file's promotion.
Set `accepted_grade_status: incomplete` on the gates and rules that should accept
such a repository, or move the file to a Debian, RPM or Alpine repository. The
Debian reader accepts a control member that is uncompressed or compressed with
gzip, xz or zstd; a `.deb` it cannot read is treated as an ordinary file outside
Debian repositories.

The upgrade marks `.deb`, `.udeb`, `.ddeb` and `.rpm` files by extension in every
format. It marks `.apk` files only in Alpine repositories and in `generic`,
`github`, `mise` and `aqua` ones, because an `.apk` anywhere else is nearly always
an Android package. An Alpine package stored in a repository of another format is
therefore regraded at its next scan, not at upgrade: until then its old scan still
reads complete. Rescan such a repository with `bypass_dedup` if it may hold one.
A Maven repository holding a stray `.deb` sees this:

- At upgrade the file's zero-finding scan reads `partial`. No download is refused.
  A quality gate with `min_security_score` refuses that file's promotion if it has
  a health score.
- After the next scan in the repository its score is recalculated and its grade
  status is `incomplete`: gates and rules with `accepted_grade_status: rated` refuse
  promotions from the whole repository.
- A rescan of the repository with `bypass_dedup` reads the bytes. A file that only
  has the name is recorded complete again, and the repository returns to `rated`
  if nothing else is incomplete. A real package stays `partial`, as above.

**What this does not cover.**

- A repository administrator can set any maintained release of the family while the
  scan policy is not instance-locked. A wrong one grades against the wrong fixed
  versions: `debian:12` on unmarked trixie builds grades them against bookworm's.
  Changing the setting does not invalidate verdicts already recorded; rescan with
  `bypass_dedup` after a change.
- A quality gate's or promotion rule's `min_health_score` reads the stored health
  score. For an ungraded package that score leaves security out once recalculated,
  but nothing refuses the package for being ungraded as `min_security_score` does,
  and a health score stored before the upgrade still counts security as 100 until
  it is recalculated.
- On the rescan endpoint, a stored blocking verdict recorded with no pin can still
  be replaced by a `clean` from a rescan of a package that names its own release,
  when that rescan cataloged at least as many components. An operating-system
  package cached under a path without a `.deb`, `.udeb`, `.ddeb`, `.rpm` or `.apk`
  extension is not recognised as one: with no release it gets the rule for the
  other formats.

Each verdict also records `components_cataloged`: how many distinct
components the scanner cataloged when it graded the bytes (migration 287).
`GET /api/v1/repositories/{key}/security/proxy-scans` returns it on every
`clean` or `vulnerable` item. `0` means the verdict was graded on the file
contents only (see the conda rule above); `null` means the scanner reported no
catalog, or the verdict was recorded before 1.11.0.

A `fail_closed` repository does not reuse a `clean` verdict that has no
findings, cataloged no components (`0` or `null`) and was recorded without a
coordinate. Verdicts are shared by every repository that serves the same
bytes, and such a verdict says only that a scan saw nothing it could grade.
The bytes are scanned again as for a first pull, and a pull whose identity
cannot be established is withheld (`423`). A `clean` verdict recorded with a
coordinate, such as a conda package graded on its contents, is reused as
before. A rescan in a repository whose format does not scan on proxy (for
example `generic`) in which the scanner catalogs nothing and finds nothing is
inconclusive: it answers `503` and records no verdict.

## Proxy-cache fast paths

A format route that gates a file buffers it and runs the gate on every
read, cache hits included. Some reads hand out a cached file without
buffering it: a presigned redirect to the cached object, a streaming cache
hit, a cached metadata hit.

- The redirect helpers that serve only files the format gates (PyPI
  distributions, and the shared `proxy_cache_fresh_redirect`) consult the
  verdict stored for the cached body's SHA-256 (the `checksum_sha256` of its
  `__cache_meta__.json`) under the Remote's own scan configuration, by the
  reuse rules above (#4514):

  | Stored verdict | `fail_closed` | `fail_open` | `record_only` |
  | --- | --- | --- | --- |
  | Reusable and blocking under the severity gate | `403` `scan_blocked` (or the redirect is declined) | same | redirected |
  | Reusable `clean` that graded something, graded as a coordinate the bytes carry themselves | redirected | redirected | redirected |
  | Anything else: none, stale, unprovable, `clean` graded on nothing, `clean` graded as a coordinate only the request names (Go, Composer, Conan, Debian, RPM, Alpine) or graded without one | redirect declined | redirected | redirected |

  A declined redirect is not an error: the request is answered by the next
  path, which reads the body itself. A `403` answered here is audited
  (`PROXY_SCAN_BLOCKED`) and counted in `ak_proxy_scan_verdicts_total`.
  Verdict reads on these paths are memoised per digest, so a new verdict
  reaches them within 30 seconds.
- The Virtual member redirect, the streaming cache hit and the cached
  metadata hit are not changed. On a Remote that scans, a file the format
  gates never reaches them: the Virtual walk and the direct route send it
  through the gate. What they serve there is what the format serves
  unscanned (a Maven POM, an index document), and that is served whatever
  any stored verdict says.

## The proxy cache and the gate

A format route that gates a file fetches it into memory first and commits it
to the proxy cache only after the gate has decided (#4514; design note:
[proxy-cache-commit-after-gate.md](proxy-cache-commit-after-gate.md)):

| Gate outcome | Proxy cache |
| --- | --- |
| Served (`clean`, `pending`, `recorded`) | The body is committed, then served. |
| `403` `scan_blocked` | The body is committed, as before. Every read of it through a scanning Remote is refused from its stored verdict, and the cached copy keeps it in the cache listing, the blocked counts, the policy-blocks queue and the rescan endpoint. It is not evicted. |
| `423` under `fail_closed` (inconclusive: no scanner, a failed or over-budget scan, an identity that cannot be established) | The body is not cached. |
| Refused by the format's own check before the gate (a Cargo index `cksum`, a Maven `.sha1`, a verified index digest) | The body is not cached. |
| `409` Package Age Policy hold | The body is committed with its hold, as before, so the hold can be released. |

An inconclusive file is therefore fetched from the upstream again on its
next pull, and it is not listed in the cache. Concurrent pulls of the same
file on one replica wait for the first pull's decision (up to 35 seconds,
at most once in the cache read and once in the single-flight re-check)
instead of fetching it again. With the cross-replica single-flight locks
(`PROXY_SINGLEFLIGHT_ADVISORY_LOCKS_ENABLED=true`), a pull that loses the
lock waits up to the 65-second hydration wait for a fill that is then
dropped.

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

## The artifacts routes

The repository `artifacts` routes behave the same for every enforced format.
The formats gated in 1.12.0 (Go, RubyGems, Composer, Pub, Conan, CocoaPods and
Swift) follow the rules the earlier formats (npm, PyPI, Maven, NuGet, Cargo
and the rest of the [coverage table](#coverage)) already did. For a Remote
repository that scans on proxy:

| Route | What it returns | Gate |
| --- | --- | --- |
| `GET /api/v1/repositories/{key}/artifacts` | The files the proxy cache holds, rebuilt from the proxy-cache catalog: path, size, when it was cached, download count. Each item has a synthetic id and `analyzable: false`. | None. It serves no bytes and does not read verdicts, so a cached file is listed whatever its verdict. |
| `GET /api/v1/repositories/{key}/artifacts/*path` | The metadata (JSON) of an `artifacts` row at that path; `404` when there is none. It never reads the proxy cache or the upstream. | None. It serves no bytes. |
| `GET /api/v1/repositories/{key}/download/*path` | `403` `scan_on_proxy_route_required` (see [The generic download route](#the-generic-download-route)), for a file the cache or the upstream would supply and for an `artifacts` row alike (#5076). | Refuses proxied files and rows. |
| The format route (`/go/{key}/...`, `/gems/{key}/...`, ...) | An `artifacts` row: its bytes from storage, through the gate. Otherwise the file through the gate. | Gates proxied files and rows. |

The reasoning:

- The listing and the metadata route are catalogs, not downloads. The web UI
  lists a Remote's cached files through the first route and downloads one
  through the generic download route, which refuses it for a scanning
  Remote; a client pulls it through the format route, which gates it.
- The gate grades bytes against the coordinate a format route parses from its
  own request (#3003), so only the format route can run it. The generic route
  has no such parser and refuses instead of serving unscanned.
- An `artifacts` row in a Remote repository (from replication, or recorded
  before proxied content stopped being stored as rows) is content the
  repository holds, not a proxied fetch. The format route serves it from
  storage through the gate (#4514): a blocking verdict for its SHA-256 is
  the `403`, under `fail_closed` a row with no reusable verdict is scanned
  inline (`423` if the scan is inconclusive), under `fail_open` it is served
  `pending` and scanned in the background, and a row over the scan cap is
  `423` under `fail_closed` and served `pending` otherwise. The row is
  graded as the coordinate the request names, by the same identity rule a
  proxied file of that format is, so a row whose archive declares another
  package or version, cannot be read, or holds two entries at one path is
  withheld under `fail_closed` exactly as the proxied file would be. The
  package routes of Go, RubyGems, Composer, Pub, Conan, CocoaPods and Swift
  (#4514) and of NuGet, Debian `pool/`, RPM and Alpine (#5076) do this; see
  [Known gaps](#known-gaps) for the rest. The generic download route cannot
  grade a row, so it refuses it with the same `403`
  `scan_on_proxy_route_required` as a proxied file (#5076).

For a Virtual repository, `GET .../artifacts/*path` serves a member's bytes
through the member walk, so it takes the same refusal as the generic download
route: `403` when a Remote member the caller may read scans under the
stricter-of-two rule (see [Virtual repositories](#virtual-repositories)). The
listing aggregates the `artifacts` rows of the members the caller may see and
serves no bytes.

A unit test in `api/handlers/repositories.rs`
(`generic_route_checks_exactly_the_enforced_formats_4442`) pins the generic
route's refusal to exactly the formats `GET /api/v1/formats` reports as
`enforced`, and names each 1.12.0 format, so a format cannot adopt the gate
without the generic route refusing it too.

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
| `go` | `go` | enforced | Module `.zip` downloads, Remote and Virtual, graded as the requested `module@version` and on their contents (see [Archive formats graded on their contents](#archive-formats-graded-on-their-contents)). `.mod`, `.info`, `@v/list` and `@latest` are not gated. |
| `rubygems` | `rubygems` | enforced | `.gem` downloads, Remote and Virtual. The gem is graded as the `{name}-{version}` its file name names, which its gemspec must declare. Spec indexes and the JSON API are not gated. |
| `oci` | `docker`, `podman`, `buildx`, `oras`, `wasm_oci`, `helm_oci` | enforced | Image manifests: the whole image (config and layers) is scanned, and blob pulls re-check the verdict of the image they belong to. Remote and Virtual. |
| `helm` | `helm` | accepted | |
| `rpm` | `rpm` | enforced | Every file on the `/packages/` route and the catch-all, Remote and Virtual, except repository metadata and signing material (anything under `repodata/`, `repomd.xml` and its signature and key, `.treeinfo`, `media.repo`, `RPM-GPG-KEY*`, `.asc`/`.sig`/`.gpg`/`.key` files). An `.rpm` is graded as itself on the release its dist tag names (see [Operating-system packages](#what-the-gate-does)); any other file (a `.drpm`, an installer image) is inconclusive. A package of a published `@N` snapshot is served checksum-verified against the snapshot and is not gated. |
| `debian` | `debian` | enforced | Every `pool/` file except `.dsc`, `.buildinfo` and `.changes`, and the `.deb`/`.udeb`/`.ddeb` packages of a `dists/` or flat layout, Remote and Virtual. A binary package is graded as itself on the release the remote's `Release` names (see [Operating-system packages](#what-the-gate-does)); a source tarball or diff is inconclusive. `Release`, `InRelease`, `Packages`, `Sources`, every other index and the installer files under `dists/` (`installer-<arch>/`) are not gated. |
| `conan` | `conan` | enforced | Every recipe and package file except `conanfile.py`, `conanmanifest.txt` and `conaninfo.txt`, Remote and Virtual: the `.tgz` archives (`conan_export.tgz`, `conan_sources.tgz`, `conan_package.tgz`) and any other file name, graded as the requested `name/version` and on their contents (see [Archive formats graded on their contents](#archive-formats-graded-on-their-contents)). A file that is not a gzipped tar (a zstd `.tzst`, a Conan 2 metadata file) is inconclusive: `423` under `fail_closed`. The three metadata files, revision lists and search are not gated. |
| `cargo` | `cargo` | enforced | `.crate` downloads, Remote and Virtual. |
| `generic` | `generic`, `github`, `mise`, `aqua` | accepted | |
| `conda` | `conda` | enforced | `.conda` and `.tar.bz2` package downloads, Remote and Virtual, including the `/t/<token>/` URL forms. A `.sigs` attestation sidecar follows its package: a stored verdict that blocks the package refuses the sidecar too. Channel indexes (repodata in every encoding, channeldata, shards) are not gated. |
| `terraform` | `terraform`, `opentofu` | accepted | |
| `alpine` | `alpine` | enforced | `.apk` downloads on the `{branch}/{repository}/{arch}/` route, Remote and Virtual, graded as themselves on the release the branch names (see [Operating-system packages](#what-the-gate-does)). `APKINDEX.tar.gz` and the signing key are not gated. |
| `conda_native` | `conda_native` | enforced | As `conda` (the same route). |
| `composer` | `composer` | enforced | Dist archives on the `dist/` route, Remote and Virtual, graded as the requested package version and on their contents (see [Archive formats graded on their contents](#archive-formats-graded-on-their-contents)). Package metadata is not gated. |
| `hex` | `hex` | accepted | |
| `cocoapods` | `cocoapods` | enforced | Pod archives on the `pods/` route, Remote and Virtual, graded on their contents (see [Archive formats graded on their contents](#archive-formats-graded-on-their-contents)). The pod's own `.podspec.json` must declare the requested name and version. Specs and CDN index files are not gated. |
| `swift` | `swift` | enforced | Source archives (`{scope}/{name}/{version}.zip`), Remote and Virtual, graded on their contents (see [Archive formats graded on their contents](#archive-formats-graded-on-their-contents)). Release metadata, release lists and `Package.swift` are not gated. |
| `pub` | `pub` | enforced | Package archives on the `packages/{name}/versions/{version}.tar.gz` route, Remote and Virtual. The root `pubspec.yaml` must declare the requested name and version; the scanner then catalogs the package from it. The JSON API is not gated. |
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
| `agentplugins` | `agentplugins` | accepted | Hosted only: there is no proxied download to gate. Uploads are scanned on publish. |
| `mcp` | `mcp` | accepted | |
<!-- coverage-table:end -->

## Known gaps

- **A non-scanning Remote member of a scanning Virtual, addressed
  directly,** serves by its own configuration. It does not scan, so its
  format route and the generic download route stream what its cache or its
  upstream hold, including a package the Virtual refuses (a refused body
  stays in the member's cache; see
  [The proxy cache and the gate](#the-proxy-cache-and-the-gate)). To enforce
  the Virtual's policy for every client, enable scan-on-proxy on the member
  too, or do not grant clients read access to the member.
- **With `TRIVY_IGNORE_EMBEDDED_POM_DECLARATIONS=true`, any shaded library
  whose own `META-INF/maven/**` wasn't carried into the jar is flagged by
  neither engine.** maven-shade embeds the original build POM, so the
  shaded dependency is named only by that POM's declaration. For example,
  jackson-core's shaded fastdoubleparser has no `pom.properties` in the
  jar. Grype has ignored embedded POM declarations since #5340, and the
  opt-in makes Trivy ignore them too. The default (`false`) keeps grading
  them. #6261 tracks a shading heuristic for both engines.
- **Maven-layout archives other than `.jar`/`.war`/`.ear`** (`.aar`,
  `.hpi`/`.jpi`, `.nbm`, `.jmod`, `.rar`, `.zip`) are scanned as raw files,
  not unpacked, and carry no identity pin.
- **Package rows in a Remote repository.** A Remote can hold `artifacts`
  rows of its own (from replication, from a publish into the remote, or
  recorded before proxied content stopped being stored as rows).
  - Go, RubyGems, Composer, Pub, Conan, CocoaPods, Swift (#4514), NuGet,
    Debian `pool/`, RPM and Alpine (#5076): the format route serves such a
    row through the gate (see [The artifacts routes](#the-artifacts-routes)).
    For NuGet, if the blob has gone missing and the row records a SHA-256,
    the re-fetched bytes are held to that digest instead of being scanned,
    and a stored `vulnerable` verdict for that digest refuses the pull
    (`403`); a row with no digest is re-fetched through the gate.
  - The other enforced formats: the format route still serves a row whose
    blob is present from storage without the gate.
  - Every enforced format: the generic download route refuses the row
    (`403` `scan_on_proxy_route_required`, #5076).
  - Through a Virtual, a Remote member's rows are never read like a hosted
    member's: a Remote member is resolved through its proxy cache, and a
    Remote with no `upstream_url` cannot exist (the `check_upstream_url`
    constraint) and would be skipped by the member walk anyway (#5076).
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
- **CocoaPods and Swift have no advisory data in the bundled scanner.** The
  engine catalogs a `Podfile.lock` or `Package.resolved`, but no advisory
  database it ships covers either ecosystem, so a pod or Swift package is
  only ever `vulnerable` for something of another ecosystem inside it (a
  vendored `Gemfile.lock`, `package-lock.json`, a jar).
- **Hex is not gated.** `hex` stays `accepted` (#4106): the scan workspace
  does not unpack a Hex tarball (an uncompressed outer tar around
  `contents.tar.gz`), so wiring the gate would grade bytes nothing read.
- **Only bytes fetched through the repository are gated.** A CocoaPods
  Remote proxying the CocoaPods CDN serves podspecs whose `source` names a
  git repository or an outside URL, and the client fetches the pod from
  there, not through the `pods/` route; the same holds for a Composer
  package installed from `source` (a VCS checkout) instead of its `dist`,
  and for a Go client whose `GOPROXY` falls back to `direct`.
- **Go: only `GOPROXY` without a fallback fully enforces the gate.** With
  `GOPROXY=https://<ak>/go/<repo>,direct`, `go` moves on to `direct` when
  the repository answers 404 or 410. With `GOPROXY=https://<ak>/go/<repo>|direct`
  it moves on after *any* error, including the `403` `scan_blocked`, the
  `423` and the 5xx a failing upstream gets. In both cases the client then
  fetches from the VCS without going through the gate. `@v/list`,
  `@latest`, `.info`, `.mod` and `.zip` answer with a 5xx, never a 404, when
  the upstream cannot answer (5xx, 429, no connection, timeout) or refuses
  the Remote's own credentials, whether they are configured as upstream auth
  or embedded in the upstream URL as `user:pass@` (#6214). On a Remote that
  is a 502 or 503 (a scanning Remote's `.zip` can answer 500). Through a
  Virtual it is a 503 with `Retry-After` when no member served. A 401/403 to
  a Remote with no credentials stays a 404 on `@v/list`, `@latest` and
  `.info`, and on every route through a Virtual, because an S3-style
  upstream answers 403 for a key it does not hold. So `,direct` falls through
  only for a module the upstream really does not have (or refuses
  anonymously), or an `@latest` the age gate withholds on purpose. To
  enforce the gate for every module, set `GOPROXY=https://<ak>/go/<repo>`
  with no fallback. Modules that match `GOPRIVATE` or `GONOPROXY` also skip
  the proxy, so keep those patterns limited to modules you trust.
- **One stored verdict per digest.** A digest holds one verdict row, so
  byte-identical files pulled alternately as two coordinates (see
  [Verdicts and freshness](#verdicts-and-freshness)) are scanned again on
  each switch, and the proxy-scans view, the dashboard and the listings show
  the verdict of the coordinate graded last.
- **Conan references are graded by name and version only.** The Conan pin
  is the requested `name/version`; the user, channel and revisions are not
  part of what the engine grades, so two revisions of one version get the
  same advisories.
- **OS packages need a release the scanner has a feed for.** A Debian
  package from a remote whose `Release` names another origin (a vendor
  repository built on Debian) and whose version names no Debian release, an
  RPM without an `el`, `fc` or `amzn` dist tag (a third-party package), an Alpine
  package requested through a branch that names no release (`latest-stable`),
  and a package of a release the bundled scanner has no feed for (Debian
  `sid`) are
  inconclusive: `423` under `fail_closed`, served `pending` and never given a
  verdict under `fail_open`. A Debian Remote that has never served its
  `Release` (no `apt update` through it) falls back to the version, so a
  package of the base release (`2.10-3`) is inconclusive until one has.
- **Debian source packages and RPM non-packages are inconclusive.** Under
  `fail_closed` a scanning Debian Remote withholds source tarballs and diffs
  from `pool/` (`apt-get source` fails), and a scanning RPM Remote withholds
  every file that is not an `.rpm` and not repository metadata (`.drpm`
  deltas, installer trees under `images/` or `LiveOS/`).
- **OS package paths and releases come from the upstream's metadata.** A
  Remote does not verify the upstream's signature on `Release` /
  `InRelease` or `repomd.xml`; it re-signs what it serves. The release a
  Debian package is graded against is the one that `Release` names, and the
  paths a client fetches packages from are the ones the upstream's
  `Packages` (`Filename`) and `primary.xml` (`location`) name. Both are
  trusted as the package bytes themselves are: an upstream that names an
  older release than the package's own grades it against that release's
  feed, and a package file the upstream's index places under a metadata name
  (a `.dsc`, a `repodata/` path, a `.asc` file) streams unscanned. Alpine
  file names and branches come from the client's request, and an RPM's
  release from its own header.
- **Conda `.sigs` sidecars** follow the stored verdict of their package's
  cached bytes. Before the package has been pulled through the repository
  there is nothing to follow and the sidecar is served.
- **NuGet symbols packages** (`.snupkg`) are scanned without an identity pin:
  they hold `.pdb` files and no package identity the engine grades, so a
  vulnerable verdict blocks them but a missing pin does not withhold them.

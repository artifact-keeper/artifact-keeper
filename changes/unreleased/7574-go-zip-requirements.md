---
section: Fixed
issues: [#7574]
risk: low
affects: [go, remote, scanning]
---
- **A proxied Go module zip is no longer graded on the requirements in its own `go.mod`** (#7574). The scan counted every `require` line as an installed package, so `k8s.io/api@v0.37.1` was refused with 403 `scan_blocked` for the minimum versions of `golang.org/x/net` and `golang.org/x/text` it declares, and `google.golang.org/grpc`, `k8s.io/client-go` and others the same way. A `require` line only sets a minimum: the consumer's build selects one version of each module and downloads that zip through the same Remote, where it is graded on its own coordinate. When a module zip is scanned as the requested `module@version`, its `go.mod`, `go.sum`, any other ecosystem's lockfile or manifest and its `.github` YAML files are now removed from the scan workspace first, as #6440 does for crates. The module itself, and any binary or archive it bundles, stays graded. The rescan endpoint (`POST /api/v1/repositories/{key}/security/proxy-scans/rescan`) prepares and grades a zip cached by a Go Remote the same way, and answers 503 `RESCAN_REQUEST_PINNED` without scanning when the zip is not the module version its path names. A verdict already stored for a zip is still reused until it expires (30 days) or the CVE scanner version changes; a rescan of the zip replaces a verdict its pull recorded at once.

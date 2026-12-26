---
section: Changed
issues: [#7516]
risk: none
migration: none
affects: [remote, scanning]
action_required: false
---
- **A proxied file over the scan size cap is no longer downloaded just to be refused** (#7516). With scan-on-proxy on, a file over 200 MiB was read from the upstream up to the cap and then thrown away, on every pull: under `fail_closed` before the `423`, under `fail_open` before the same file was streamed from the start. When the upstream declares the file's size, the proxy now decides from that and reads none of the body. A file whose size is not declared is still cut off at the cap.

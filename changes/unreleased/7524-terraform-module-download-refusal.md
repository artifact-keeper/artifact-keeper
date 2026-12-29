---
section: Security
issues: [#7524]
risk: behavior-change
migration: none
affects: [terraform, remote, virtual, quarantine]
action_required: false
---
- **A Terraform module archive under a Package Age Policy hold is refused at `/download`** (#7524, GHSA-gwpp-wwr6-6g66). When the upstream names no archive type, a Remote or Virtual repository reads the archive first. If that read was refused or failed, the answer named the upstream's own location; it is now the refusal or the error itself: `409` for a hold, `404` for a missing archive, a `5xx` for an upstream failure. Through a Virtual, a member's `409` or `403` is final at `/download` and `/archive`; a lower member no longer serves the module instead. Module sources this server does not proxy (`git::`, `s3::` and similar) are still handed to the client unchanged, and the policy does not cover them.

---
section: Security
issues: [#7452]
risk: behavior-change
migration: none
affects: [api]
action_required: false
---
- **The gRPC API refuses accounts that must change their password** (#7452, GHSA-fhj2-x932-g4pv). An account whose password is flagged for change (first-boot default, reset by an administrator, or expired) is now refused on the gRPC API with `FAILED_PRECONDITION` until the password is changed, as the REST API already answers it with 428. This applies to every credential of that account. After the password is changed, gRPC calls work as before. A script that talks only to gRPC as a flagged account (for example the built-in admin before its first password change) must change that account's password first.

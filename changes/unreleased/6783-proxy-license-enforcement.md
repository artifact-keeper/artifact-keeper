---
section: Added
issues: [#6783]
risk: behavior-change
migration: online
affects: [scanning]
action_required: true
---
- **Scan-on-proxy evaluates license policies before serving packages** (#6783). Enabled blocking policies can now refuse downloads, including cached downloads, with a `license_blocked` response. Review global and repository policies and their unknown-license settings before upgrading. Rescan older cached verdicts before enabling blocking rules. Requests with a legacy verdict return HTTP 503 under those rules until a fresh scan records the licenses.

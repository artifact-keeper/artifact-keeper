---
section: Removed
issues: [#5160]
risk: behavior-change
migration: none
affects: [webhooks, notifications]
action_required: true
---
- **Removed the dead email-subscription event tokens `scan.completed`, `scan.failed`, `license.violation` and `vulnerability.detected`** (#5160). These tokens were accepted by the API but no producer ever emitted them, so subscriptions could never be delivered. Existing subscriptions that still contain them must be updated to use `proxy_scan.vulnerable`, which is now emitted by scan-on-proxy.

---
section: Changed
issues: [#6818]
risk: behavior-change
migration: none
affects: [docker, api]
action_required: false
---
- **Registry rate limits group IPv6 clients by /64 and count mapped IPv4 addresses with their IPv4 address** (#6818). OCI can reject an exhausted shared IP budget before credential verification when no identity exemption can apply. Adjust budgets for clients sharing a prefix.

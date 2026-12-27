---
section: Security
issues: [#7524]
risk: behavior-change
migration: none
affects: [npm, remote, virtual]
action_required: false
---
- **The npm `/-/` endpoints follow the origin rules of a scan policy** (#7524, GHSA-85h2-35qc-rw8f). A Remote whose upstream a policy denies already served no packages, but search, attestations, signing keys and the other `/-/` requests still went to that upstream. Requests that would be forwarded now answer 403 on such a Remote, and nothing is sent. A Virtual repository goes on to its next member, unlike for tarballs, where the refusal of one member ends the request. It answers 404 if no member is left.

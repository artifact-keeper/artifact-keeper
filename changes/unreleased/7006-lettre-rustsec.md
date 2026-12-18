---
section: Security
issues: [#7006]
risk: none
migration: none
affects: []
action_required: false
---
- **`lettre` updated to 0.11.26** (#7006), which fixes RUSTSEC-2026-0665, RUSTSEC-2026-0668 and RUSTSEC-2026-0669 (header injection, SMTP command injection and a file-transport path traversal in the mail library).

---
section: Security
issues: [#7747]
risk: none
migration: none
affects: []
action_required: false
---
- **The debug form of a user record no longer contains secrets** (#7747). It printed the password hash, the TOTP secret and the TOTP backup codes, which would have reached the log if a user or a validated API token was ever logged that way. No such log line was found; this is a safeguard. The fields now read `[REDACTED]`.

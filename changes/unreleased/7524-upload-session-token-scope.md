---
section: Security
issues: [#7524]
risk: low
migration: none
affects: [tokens, api]
action_required: false
---
- **A repository-restricted token reaches only the upload sessions of its own repositories** (#7524, GHSA-vp6w-f6jv-g8pc). Reading the status of a chunked upload session, cancelling it, and completing it checked that the caller owns the session, but not (or, for a completion, not before answering `Prefer: respond-async`) that the token may use the session's repository. A session outside the token's repositories now answers 404, like a session that does not exist, also when a chunk is sent to it (refused with 403 before). Sessions and unrestricted tokens are unchanged.

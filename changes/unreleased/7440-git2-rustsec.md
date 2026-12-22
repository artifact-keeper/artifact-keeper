---
section: Security
issues: [#7440]
risk: low
migration: none
affects: []
action_required: false
---
- **The WASM plugin git transport moves to git2 0.22 (libgit2 2.0)** (#7440). git2 0.21.0 is affected by RUSTSEC-2026-0706, a null pointer passed to `slice::from_raw_parts` when reading a binary diff without data. The plugin transport never builds a diff, so the advisory was not reachable from the server, the bump clears the Security Audit finding. No change to how plugins are fetched.

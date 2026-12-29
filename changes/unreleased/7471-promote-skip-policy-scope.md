---
section: Added
issues: [#7471]
risk: none
migration: none
affects: [tokens, api]
action_required: false
---
- **A `promote:skip-policy` API-token scope lets a release job use the `skip_policy_check` override without an admin credential** (#7471). Since #4203 the override is admin-only, so a pipeline that needs it for an agreed exception had to hold an admin token. An admin can now mint a token with `promote:artifacts` and `promote:skip-policy`; that token may set `skip_policy_check` on both promote routes. The scope is admin-only to mint, does not promote on its own, and a `promote:artifacts` token without it still gets 403. The override is recorded in `promotion_history` as before (`policy_check_skipped`).

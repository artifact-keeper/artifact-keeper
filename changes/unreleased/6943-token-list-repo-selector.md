---
section: Fixed
issues: [#6943]
risk: low
migration: none
affects: [tokens, api, web-ui]
action_required: false
---
- **Personal API token listings report the repository restriction of each token** (#6943). `GET /api/v1/users/{id}/tokens`, `GET /api/v1/users/me/tokens` and `GET /api/v1/profile/access-tokens` did not return the restriction a token was minted with, so the web UI listed a token limited to one repository, or to a pattern, label or format selector, as "All repos" although the restriction was enforced. Each token now carries `repo_selector`, always present and `null` for a token with no selector, and `repository_ids`, the explicit repository restriction (empty when none), as service-account token listings already did. The OpenAPI spec documents both fields.

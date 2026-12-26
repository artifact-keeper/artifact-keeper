---
section: Added
issues: [#7530]
risk: none
migration: none
affects: [tokens, api]
action_required: false
---
- **Users who are not instance administrators can preview which repositories a personal token's selector matches** (#7530, artifact-keeper-web#1333). The web's Preview Matched Repos button on Create Access Token called the service-account preview, which is admin only, so everyone else got a 403. `POST /api/v1/auth/tokens/repo-selector/preview` takes the `repo_selector` of a `POST /api/v1/auth/tokens` request, refuses the same selectors with the same 400, and lists only the matched repositories the caller can read (public and internal ones, private ones it holds a grant with the read action on, and for a repository-restricted token only what that token reaches), so a repository the caller cannot read is never named.

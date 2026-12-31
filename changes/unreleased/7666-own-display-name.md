---
section: Fixed
issues: [#7666]
risk: none
migration: none
affects: [api, web-ui]
action_required: false
---
- **Users can change their own display name without administrator rights** (#7666). The My Profile page saved through `PATCH /api/v1/users/{id}`, which only an administrator may call, so every other user got a 403. The new `PATCH /api/v1/users/me` changes the caller's display name and nothing else: a request that also names `email`, `is_admin` or another field is refused with 400. The email address stays with the administrator, because it is unique across accounts and a new one is not verified. The route accepts only a sign-in session, no API token, and refuses an account managed by an identity provider, whose next sign-in would overwrite the name. The web UI has to use the new route before the page works for these users.

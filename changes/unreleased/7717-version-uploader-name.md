---
section: Fixed
issues: [#7717]
risk: none
migration: none
affects: [api, web-ui]
action_required: false
---
- **The version history of an artifact names who uploaded each revision** (#7717). `GET /api/v1/repositories/{key}/versions/{path}` returned only the user's ID, which a non-administrator cannot resolve. Each entry now also has `uploaded_by_username`, as the artifact itself has; `uploaded_by` is unchanged. The name is `null` for an anonymous upload or a deleted user. The Versions tab shows it with a web UI release that reads the field.

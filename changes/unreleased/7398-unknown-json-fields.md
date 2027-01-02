---
section: Fixed
issues: [#7398]
risk: behavior-change
migration: none
affects: [api]
action_required: false
---
- **Permission rules and the age gate config refuse JSON fields they do not know** (#7398). `POST /api/v1/permissions`, `PUT /api/v1/permissions/{id}` and `PUT /api/v1/repositories/{key}/age-gate` answered 200 and dropped such a field, so a top-level `path_pattern` stored a grant on the whole repository and `dry_run` left the age gate enforcing. They now answer 400, name the field and store nothing. A malformed age gate body also answers 400 instead of 422.

  Upgrade note: a client that sends extra fields to these endpoints now gets a 400. This includes sending a `GET` response back with one value changed, because the response carries fields the write does not take, such as `id` or `repository_key`. Send only the documented fields.

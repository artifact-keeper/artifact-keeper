---
section: Added
issues: [#6096]
---
- **Build records can be deleted** (#6096, artifact-keeper/artifact-keeper-web#618). `DELETE /api/v1/builds/{id}` and `POST /api/v1/builds/delete` (1 to 100 distinct ids, duplicates dropped before the count, a per-id result) delete the record and its artifact list, the artifacts in repositories stay. The creator (from a signed-in session) or an administrator can delete a build. With an API token it needs `delete:artifacts`, which only an administrator can mint. Each deletion writes a `BUILD_DELETED` audit row. A repository-scoped token, even an administrator's, now updates (`PUT /api/v1/builds/{id}`), attaches artifacts to (`POST /api/v1/builds/{id}/artifacts`) and deletes only its own builds, a foreign build answers 403 where an administrator's scoped token used to change it

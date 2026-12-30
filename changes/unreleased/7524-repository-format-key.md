---
section: Security
issues: [#7524]
risk: behavior-change
migration: none
affects: []
action_required: true
---
- **Creating a repository always checks that its format is enabled** (#7524, GHSA-qrr5-pq26-6gh8). `POST /api/v1/repositories` looked up the request's `format_key` instead of the format when one was sent. The format's own handler is now checked either way, and `format_key` must name an enabled plugin handler. The key of a built-in format, such as `npm`, is refused there even when it repeats the format.

  Upgrade note: a create request whose `format_key` names a built-in format, or a plugin that is not installed, is now refused with 400; leave `format_key` out for a built-in format. So is `format: "oci"`, also in a configuration import, which created a generic repository: use `docker`, `podman` or `oras`. Existing repositories are not changed. To find repositories with a key that no plugin has: `SELECT key, format, format_key FROM repositories r WHERE format_key <> '' AND NOT EXISTS (SELECT 1 FROM format_handlers h WHERE h.format_key = r.format_key AND h.handler_type = 'wasm');`. To clear the keys of built-in formats among them, which never had a use: `UPDATE repositories SET format_key = NULL WHERE format_key = format::text OR format_key IN (SELECT format_key FROM format_handlers WHERE handler_type = 'core');`

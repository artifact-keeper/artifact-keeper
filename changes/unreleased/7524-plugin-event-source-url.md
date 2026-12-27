---
section: Security
issues: [#7524]
risk: low
migration: none
affects: [api]
action_required: true
---
- **Plugin events no longer show the credentials in a WASM plugin's git URL** (#7524, GHSA-78vv-6r9j-jq63). A plugin installed from a URL with credentials in it had that URL written as given to its `installed` event and to the service log, and `GET /api/v1/plugins/{id}/events` returns events to any signed-in user or token. The user name, password, query string and fragment are now removed before a source is logged or stored in an event, from events that were stored earlier when they are read, and from the `source_url` that a plugin reload returns. Reloading a plugin from such a URL works as before. What to do after upgrading: if you installed a plugin from a URL that carried credentials, replace those credentials on the git host, then uninstall the plugin and install it again with the new URL.

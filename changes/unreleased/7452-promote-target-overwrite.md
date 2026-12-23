---
section: Security
issues: [#7452]
risk: behavior-change
migration: none
affects: [api]
action_required: false
---
- **A refused promotion onto a version the target repository already holds no longer replaces that version's stored content** (#7452, GHSA-6vhh-x2pp-j3q8). A promotion wrote its copy into the target's storage before checking whether the target already held the artifact's path. On the filesystem storage backend, most formats store an artifact under a key derived from its path alone, so the copy replaced the existing release's file and the promotion then answered 409 ("already exists"). From then on the release no longer held its own content: downloads of that version failed their integrity check, or, on formats whose download does not check stored content, returned the promoted content instead. The single, bulk and approval-execute promotion routes now check the target before writing anything, while holding the target's publish lock for that object (shared with Maven and npm publishes), and refuse with 409 without touching storage. A promotion of a recorded MCP server version is also refused before anything is written. A promotion onto a deleted version with other content is now refused (409) when that deleted version is a release, as a hosted upload over it already was, so it can still be restored. A promotion that waits more than 10 seconds for another promotion or publish of the same object answers 503 and can be retried. Versions damaged this way before the upgrade stay damaged: their file has to be restored from a backup or rebuilt, then deleted and published again.

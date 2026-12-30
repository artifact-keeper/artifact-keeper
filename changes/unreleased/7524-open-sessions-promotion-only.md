---
section: Security
issues: [#7524]
risk: behavior-change
migration: none
affects: [incus, generic, api]
action_required: false
---
- **An upload session that is already open follows the promotion-only setting** (#7524, GHSA-qchq-8492-m8vr). When a repository is made promotion-only, sessions opened before that on `/api/v1/uploads` (`403`) and on the Incus chunked upload routes (`409`) no longer accept chunks or completion. They can still be cancelled. An `/api/v1/uploads` session can be completed if the setting is turned off again before the session expires.

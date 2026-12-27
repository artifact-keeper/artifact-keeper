---
section: Security
issues: [#7524]
risk: behavior-change
migration: none
affects: [api]
action_required: true
---
- **A registry login can no longer create API tokens** (#7524, GHSA-vjh7-jmh2-45xr). The short-lived tokens that `/v2/token` (including its refresh grant) and the Conan login return still pull and push, but the routes that create API tokens now refuse them with 403. **Action required:** a script that creates API tokens with such a token must sign in at `/api/v1/auth/login` instead, or use Basic authentication or an API token. A web session from before the upgrade keeps working, but it cannot create an API token or approve a device sign-in (`ak auth login`) until the user signs out and in again; a refresh is not enough. During a rolling upgrade, a session that an old replica signs in or refreshes also needs this, so finish the upgrade first. A CI account that is an administrator and signs in with its CI identity can no longer create tokens for service accounts; use an API token of an administrator for that.

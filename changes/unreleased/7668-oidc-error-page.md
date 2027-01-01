---
section: Fixed
issues: [#7668]
risk: behavior-change
migration: none
affects: [api]
action_required: false
---
- **A refused or expired OIDC login ends on the sign-in error page instead of raw JSON** (#7668). When the provider answers with an error, or the login state is unknown, used or expired, the OIDC callback sends a browser to `/callback?error=<code>`, which explains the error and links back to the login.

  The code comes from a fixed list (`access_denied`, `invalid_request`, `server_error`, `temporarily_unavailable`, `expired`, `login_failed`). The text the provider sent is never put in the address. A client whose `Accept` header does not list `text/html` still gets the 401 or 400 JSON answer.

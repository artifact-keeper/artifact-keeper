---
section: Security
issues: [#7524]
risk: behavior-change
migration: none
affects: [conda_native, scanning, tokens, api]
action_required: true
---
- **Environment, conda warm and proxy rescan writes check the token's own scopes** (#7524, GHSA-mfpm-mr8c-8jfc). Storing or deleting an environment, starting or cancelling a conda warm job and rescanning a proxy-cached path checked what the token's owner may do, not the token's scopes. They now need `write:artifacts` (`delete:artifacts` to delete an environment). The shared check behind repository writes and deletes also refuses a token that carries no write or delete scope at all, which includes the upload negotiation of `git lfs push`. Password and SSO sessions are unchanged, and a read-only token can still list warm jobs. A browser (device) sign-in with `ak auth login` counts as a token here: its session has a scope list, and `ak auth login --device` asks only for `read:artifacts` unless `--scope` says otherwise.

  **Action required:** check the tokens of CI jobs that use these routes before you upgrade. These tokens now get 403. A read-only token, on all of these routes and on Git LFS upload negotiation. A token with `write:repositories` but not `write:artifacts`, when it stores an environment, starts or cancels a warm job, or rescans. A `write:artifacts` token, such as an ordinary CI publish token, when it deletes an environment. For storing, warming, rescanning and Git LFS pushes, give the job a token with `write:artifacts`, which its owner can mint. A cleanup job that deletes environments needs a token with `delete:artifacts`. Only an administrator can mint that scope, so ask one for the token and replace the one in the job. The other artifact delete routes already require it.

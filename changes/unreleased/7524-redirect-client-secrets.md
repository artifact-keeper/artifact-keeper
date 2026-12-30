---
section: Security
issues: [#7524]
risk: behavior-change
migration: none
affects: [azure, gcs, oidc]
action_required: true
---
- **OIDC and cloud storage login credentials are no longer sent to the host a redirect names** (#7524, GHSA-94m4-3mxj-9qvp). The OIDC token request, the Azure service principal login, the Google Cloud service account login and the Azure server-side copy repeated their credential when the endpoint redirected to another origin. They now follow a redirect only on the same origin. The upgrade of the same host from `http` to `https` on the default ports is still followed.

  Upgrade note: sign-in fails when an identity provider's `token_endpoint` redirects to another scheme, host or port. The provider must publish the final URL in its discovery document.

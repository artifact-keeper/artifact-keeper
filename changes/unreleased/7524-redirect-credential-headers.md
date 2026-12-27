---
section: Security
issues: [#7524]
risk: behavior-change
migration: none
affects: [webhooks, scanning]
action_required: true
---
- **Webhook deliveries, Artifactory migrations and Dependency-Track calls no longer send their credentials to the host a redirect names** (#7524, GHSA-94m4-3mxj-9qvp). A webhook's custom headers and the `X-JFrog-Art-Api` token of an Artifactory migration and the Dependency-Track `X-Api-Key` were repeated when the configured endpoint redirected to another origin. A delivery or a Dependency-Track call now follows a redirect only on the same origin. A migration still follows Artifactory's redirect downloads to S3, GCS or a CDN, without the credential. The upgrade of the same host from `http` to `https` on the default ports is still followed with it.

  Upgrade note: a webhook whose receiver answers with a redirect to another scheme, host or port now fails with that 3xx status, and is disabled when a delivery has used all its attempts. Set such a webhook to the final URL before upgrading, and enable it again if it was disabled. An Artifactory source that redirects API calls to another host name needs that host name as its URL, and so does `DEPENDENCY_TRACK_URL`.

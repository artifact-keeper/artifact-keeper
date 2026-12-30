---
section: Security
issues: [#7452]
risk: behavior-change
migration: online
affects: [saml, sso]
action_required: false
---
- **A SAML assertion is accepted only for the sign-in it was issued for, and only once** (#7452, GHSA-rppm-2gv9-j7rr). A signed assertion could be accepted outside the sign-in it answered. The assertion must now name the pending sign-in request, this provider's ACS URL and an expiry, as SAML 2.0 Web SSO requires and common IdPs send. A time value that cannot be read now refuses the Response instead of being skipped. Each accepted assertion is recorded in a new table until it expires, so it is refused if presented again on any replica. A sign-in request started at one provider is no longer accepted at another provider's ACS URL. SAML time checks now allow two minutes of clock difference between the IdP and the server, and a refusal shows the times compared. If SAML sign-in fails after upgrading, check that the IdP sends this provider's ACS URL as the Recipient (`/api/v1/auth/sso/saml/{id-or-slug}/acs`, or the full URL when `AK_EXTERNAL_URL` is set) and that server clocks are in sync. Without `AK_EXTERNAL_URL`, an ACS path that differs in letter case or was rewritten by a proxy is refused.

---
section: Security
issues: [#7452]
risk: behavior-change
migration: none
affects: [saml, sso]
action_required: true
---
- **SAML sign-in now always requires a valid IdP signature on the Response or on its assertion** (#7452, GHSA-f7q7-mc6v-49rg). A SAML provider with `require_signed_assertions` turned off accepted a Response that carried no signature at all. Every SAML Response must now be signed by the provider's configured certificate, over the assertion or over the Response document, whatever `require_signed_assertions` is set to; a Response without a signature, or a provider without a certificate, is refused. IdPs that sign their Responses or assertions, which is the default for common IdPs, are unaffected. Before upgrading, a provider whose IdP sends unsigned Responses must turn on signing at the IdP, and a provider with no IdP certificate must have the IdP signing certificate configured, or its users can no longer sign in through it.

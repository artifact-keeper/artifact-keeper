---
section: Fixed
issues: [#7759]
risk: behavior-change
migration: none
affects: [sso, ldap, saml, oidc, api, web-ui]
action_required: false
---
- **Optional LDAP and SAML settings can be cleared** (#7759, artifact-keeper-web#1361). On `PUT /api/v1/admin/sso/ldap/{id}` and `.../saml/{id}` an omitted field still keeps its value, and an empty string now clears it, as it already did for the CA certificate. This covers the bind DN, group base DN, group filter and admin group DN of an LDAP provider, and the SLO URL and admin group of a SAML provider; `admin_group` of an OIDC provider behaves the same. Until now the empty string was stored: an empty admin group counted as a group nobody is in, so every administrator of that provider lost the flag at the next login, and an empty bind DN next to a stored bind password made every login through the provider fail. A value already stored as empty is now treated as not set. Clearing the bind DN also removes the stored bind password. Clearing the admin group stops granting the administrator flag, but does not take it from users who already have it; remove it in the user management.

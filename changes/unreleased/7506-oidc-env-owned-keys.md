---
section: Fixed
issues: [#7506]
---
- **The admin SSO API no longer returns the internal `env_owned_keys` array inside an OIDC provider's `attribute_mapping`** (#7506). An OIDC provider bootstrapped from `OIDC_*` environment variables records which mapping keys the environment set in an `env_owned_keys` array stored in `attribute_mapping` (#3507). `GET /api/v1/admin/sso/oidc` and `GET /api/v1/admin/sso/oidc/{id}`, and the create, update and toggle responses, returned it, so clients that read `attribute_mapping` as a string map (the Terraform provider) failed to decode the response. The marker now stays server-side: responses leave it out, a create or update that sends it has it ignored, and an update that replaces the whole mapping keeps the stored marker, so unsetting a variable such as `OIDC_GROUPS_CLAIM` still removes the claim it set on the next boot. The env bootstrap reads the marker from the stored row. Contributed by @nicola-preda.

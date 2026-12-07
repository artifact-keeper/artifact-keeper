---
section: Fixed
issues: [#6505]
---
- **OIDC sign-in now reads the display name from the configured claim** (#6505). The callback always took the display name from the `name` claim and ignored the display-name claim set on the provider's SSO settings page (`attribute_mapping.display_name_claim`). It now reads that claim, and falls back to `name`, then `given_name` and `family_name`, when the claim is unset or absent from the token. The env-managed provider takes the claim from the new `OIDC_DISPLAY_NAME_CLAIM` variable. The display name is refreshed from the claim on every login.

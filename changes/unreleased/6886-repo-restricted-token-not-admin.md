---
section: Security
issues: [#6886]
---
- **A repository-restricted API token is never treated as an administrator, even when its owner is one** (#6886, GHSA-8jr5-m466-gr96). The admin flag was taken from the token owner without consulting the token's repository restriction, so a token an administrator restricted to some repositories could browse, curate and administer repositories outside its restriction and perform instance-wide admin actions. A repository-restricted credential now acts only through its owner's repository roles and grants, and only inside its restriction; instance-wide admin routes and the OCI `/v2` admin bypasses refuse it.

  Behaviour changes for operators:

  - **Restricted admin tokens lose admin-only actions, even inside their scope.** This covers triggering security scans, signing and signing configuration, evaluating quality gates, quarantine actions, curation rules and packages, webhook administration (including secret rotation), storage garbage collection, project creation, listing and deletion, repository creation, admin-only deletes and purges (for example the direct-delete escape hatch on promotion-only repositories, over both the REST API and OCI `/v2`), and the instance-wide admin and security reports. Automation that relied on this should use an unrestricted admin token, or grant the token owner a role on the repository (repository owner or admin) and keep the restricted token.
  - **Restricted admin tokens can no longer mint service-account tokens.** Mint service-account tokens with an unrestricted admin credential.
  - **Admin API tokens need the current password to change their owner's password.** Any API token, or any repository-restricted credential, now has to supply `current_password` on `POST /api/v1/users/me/password`, as a non-admin already did. An admin changing another user's password from an interactive session is unchanged.

---
section: Security
issues: [#7364]
risk: breaking
migration: none
affects: [tokens, api, scanning]
action_required: true
---
- **SBOM, CVE, license and scan policy, approval and promotion routes now hold a credential to its token scope and repository restriction** (#7364, GHSA-gj2p-hv3v-g2cr). These routes reached beyond what a credential was granted: any signed-in user could read every repository's license and scan policies and scan configuration, a token's action scope did not limit SBOM writes, a token minted naming a repository its owner could not read listed that repository and its packages, promotion, artifact rejection and approval requests ignored a token's repository restriction, and a public repository passed as a promotion target without a grant. Each of these now checks the token's scope and repository list together with its owner's grants, and a public promotion target, the review of an approval into one and the rejection of an artifact in a public staging repository take the same grant a private repository does, for admins as for everyone else. What to check before upgrading: tokens that generate or convert SBOMs need `write:artifacts` and tokens that delete them `delete:artifacts`; approval requests need `write:artifacts` or `promote:artifacts` and read access to the target; a repository-restricted token no longer checks license compliance against the global policy, so give its repository a policy of its own; and any account or token that promotes into, rejects in, or reviews approvals for a repository it did not create, public or private, including the built-in and SSO admins, needs a permission rule on that repository or its project. Also reported by KaloyanNaumov.

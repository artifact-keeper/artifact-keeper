---
section: Fixed
issues: [#7715]
risk: behavior-change
migration: none
affects: [api, web-ui]
action_required: false
---
- **A promotion rule can no longer be created for two repositories nothing can be promoted between** (#7715). `POST /api/v1/promotion-rules` accepted repositories of different formats, a remote or virtual source, a target that is not a local repository, and the same repository twice, and evaluating such a rule reported its artifacts as passing. Creating it now answers 400 with the reason, as the promotion itself does, and 404 for a repository that does not exist. A rule already stored for such a pair still loads and can be edited or deleted; evaluating it now fails every artifact and gives the reason.

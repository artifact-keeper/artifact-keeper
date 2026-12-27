---
section: Security
issues: [#7524]
risk: behavior-change
migration: none
affects: [helm, conan]
action_required: false
---
- **The native Helm chart delete and `conan remove` respect a `promotion_only` repository** (#7524, GHSA-7967-x373-wccf). On such a repository both now answer `403` unless the caller is an administrator or a service account, the rule the REST artifact delete already applies. The Helm chart delete also refuses remote and virtual repositories, with `405` and `400`, as the chart upload does.

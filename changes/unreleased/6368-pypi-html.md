---
section: Changed
issues: [#6368]
risk: behavior-change
migration: none
affects: [pypi, remote, virtual]
action_required: false
---
- **PyPI Simple returns the negotiated HTML media type** (#6368). Clients that prefer `application/vnd.pypi.simple.v1+html` or its `latest+html` alias receive the versioned type on the root index and project pages. Plain HTML remains the default. Each HTML representation has its own ETag.

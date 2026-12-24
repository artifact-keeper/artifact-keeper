---
section: Fixed
issues: [#7393]
risk: low
migration: none
affects: [npm, pypi, maven, cargo, go, vscode, mcp, remote, virtual, api]
action_required: false
---
- **The age gate's `451 age_gate_blocked` body said "pending review" after a reviewer rejected the version, and had no state field** (#7393). The body now carries `status` (`pending` or `rejected`) and a message to match: "was rejected by a reviewer" for a rejected review, "has no known age and is pending review" when the gate has no age for the version, and the old message otherwise. The other fields are unchanged, a client that matches on `message` sees the two new texts. This is the shared body, so it holds for npm, PyPI, Maven, Cargo, Go and VS Code Remotes and their Virtuals. Two siblings now answer the same body: the PEP 658 `.metadata` of a version whose wheel is answered with the last-known-good one was a `text/plain` 451 with no review id and is now this JSON body, and the Go 451 always had `requested_age_days: null` even when the gate knew the age. The MCP registry's `mcp_age_gate_blocked` refusal (a `404` problem body, for a server version or a pinned package) gains `review_status` (`pending` or `rejected`, named so because the RFC 9457 `status` member is the HTTP status) and a `detail` that says "was rejected by a reviewer" for a rejected review, its other members unchanged. Anonymous clients of a public Remote already saw `review_id` and now also see whether the review was rejected, never the reviewer or the reason. Contributed by @nicola-preda.

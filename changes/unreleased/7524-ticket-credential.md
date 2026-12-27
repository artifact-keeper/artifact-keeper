---
section: Security
issues: [#7524]
risk: low
migration: online
affects: [terraform, mcp, tokens, api]
action_required: false
---
- **A download ticket ends with the credential that minted it** (#7524, GHSA-232w-gqv5-g79g). A single-use `?ticket=` (from `POST /api/v1/auth/ticket`, in a Terraform provider document or in an MCP bundle URL) stayed valid for its own lifetime of up to ten minutes after the API token behind it was revoked or expired, or its session signed out. Redemption now refuses such a ticket. A request that authenticated with a ticket no longer receives new tickets in a Terraform or MCP document.

  Migration 500 adds three nullable columns to `download_tickets`; it rewrites nothing.

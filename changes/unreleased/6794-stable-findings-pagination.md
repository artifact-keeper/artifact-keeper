---
section: Fixed
issues: [#6794]
---
- **Paging through a scan's findings no longer returns some findings twice and others never** (#6794). `GET /api/v1/security/scans/{id}/findings` sorted by severity and `created_at` only, and findings written in one batch share both, so PostgreSQL was free to order the ties differently for each `LIMIT`/`OFFSET`. A Grype scan with 451 findings came back as 370 distinct ones at `per_page=10`. The finding id is now the last sort key. The same fix applies to the scan listings (`/api/v1/security/scans` and the per-artifact and per-repository ones), the blast-radius downloader pages and the admin scan queue. The order of rows that did not tie is unchanged. Contributed by @nicola-preda.

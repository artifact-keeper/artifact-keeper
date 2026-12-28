---
section: Added
issues: [#5494]
---
- **CVE blast-radius reports now list the affected artifacts that were downloaded** (#5494). `GET /api/v1/admin/security/cve/{cve_id}/blast-radius` and `/artifact/{artifact_id}/blast-radius` previously named only repositories and downloaders, so an operator triaging a CVE could not tell which artifact versions carried the finding and had been pulled. The response now includes `affected_artifacts` (artifact id, repository key, name, version, path, download count, authenticated downloader count, anonymous flag, a bounded sample of usernames, and first/last download) with `total_affected_artifacts`, `artifact_page` and `artifact_per_page`. `repository_id` and `user_id` filter this list, and `sort_by` (`repository`, `name`, `downloads`, `last_download`) with `sort_order` (`asc` / `desc`) orders it without changing the target-wide summary, `affected_repos` or `downloaders`; invalid sort values return 400.

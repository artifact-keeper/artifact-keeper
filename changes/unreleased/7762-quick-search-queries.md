---
section: Fixed
issues: [#7762]
risk: low
migration: none
affects: [database, api, web-ui]
action_required: false
---
- **Quick search no longer computes numbers it discards** (#7762). Without OpenSearch, `GET /api/v1/search/quick` also counted all matches and grouped every artifact the caller can see by format, repository and content type, and returned none of it. The search box of the web UI sends this request while the user types, so on a large instance each keystroke cost three extra passes over the artifacts. It now runs only the search itself; the results are the same. The advanced search still returns its total and facets.

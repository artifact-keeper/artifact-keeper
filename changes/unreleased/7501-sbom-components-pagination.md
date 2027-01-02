---
section: Added
issues: [#7501]
risk: none
migration: online
affects: [api]
action_required: false
---
- **`GET /api/v1/sbom/{id}/components` accepts optional `page` and `per_page`** (#7501). The endpoint returned every component of an SBOM in one response, which was huge for SBOMs with thousands of components. Sending either parameter now returns `{ items, pagination }` ordered by name then id (`per_page` defaults to 20, max 100); sending neither still returns the bare array, so existing clients are unaffected. A new index on `sbom_components (sbom_id, name, id)` serves the ordered pages.

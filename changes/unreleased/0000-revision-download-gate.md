---
section: Security
issues: [#0000]
risk: behavior-change
migration: none
affects: [generic, mlmodel, quarantine, scanning]
action_required: false
---
- **Downloading an older revision of a versioned Generic or ML model artifact now honours the artifact's quarantine and scan verdict** (#0000, GHSA-38rx-4226-p94m). Older revisions of a held, rejected or deleted artifact could still be downloaded by version number; they are now refused unless the artifact's status allows them, and on repositories with a scan policy or an upload hold only the current revision is served by number.

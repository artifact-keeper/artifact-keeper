---
section: Security
issues: [#7524]
risk: behavior-change
migration: none
affects: [vscode, virtual, remote]
action_required: false
---
- **VS Code virtual repositories no longer serve the legacy extension download from a Remote member whose age gate is on** (#7524, GHSA-3v2m-86mv-qqpx). The legacy `/extensions/{publisher}/{name}/{version}/download` route cannot evaluate the age gate, so such a member is left out, as it is refused when it is named directly. Other members still serve; when none has the extension, the answer is `503` with `age_gate_unavailable`. Use the `/gallery/...` routes of the Remote for gated extensions.

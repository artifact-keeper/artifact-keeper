---
section: Added
issues: [#7405]
risk: none
migration: none
affects: [pypi]
action_required: false
---
- **Hosted PyPI releases can now be yanked and unyanked per PEP 592** (#7405). Repository admins can mark a hosted release as yanked with an optional reason via the repository API; the HTML simple index emits `data-yanked`, the PEP 691 JSON index emits `yanked`, and the legacy JSON API reports real `yanked` and `yanked_reason` values so installers skip yanked files by default while pinned installs keep working.

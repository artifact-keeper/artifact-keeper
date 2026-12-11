---
section: Changed
issues: [#6804]
risk: none
migration: none
affects: []
action_required: false
---
- **Contributors: the layering ratchet now fails a change that removes an upward reference until the baseline is lowered with `python3 scripts/ci/layering.py write`** (#6804). A count that fell below its entry in `scripts/ci/layering-baseline.json` used to pass with a notice, so a later change could add references back up to the old number. `write` now refuses to write any count above what `check` allows (the baseline plus its pending deltas); a rename or split that keeps the total sets `AK_LAYERING_ALLOW_RAISE=1` and says why in the pull request. Nothing changes in what ships.

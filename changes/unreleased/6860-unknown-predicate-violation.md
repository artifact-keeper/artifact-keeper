---
section: Fixed
issues: [#6860]
---
- **A conda scan policy whose predicate holds a value it does not recognise now refuses the artifact** (#6860, #6824). A `min_attestation_state` other than `present` or `verified` recorded no violation, and a `max_install_script_severity` outside `info`, `low`, `medium` and `high` was read as `info`, so a package without install-script findings passed. Both now record a violation naming the predicate, and the decision record no longer lists a pass for that threshold. Writes are already validated, so this is only reachable through a hand-edited policy row or one written by a newer build. The fail-open ratchet for `policy_service.rs` goes from 4 to 3. Contributed by @nicola-preda.

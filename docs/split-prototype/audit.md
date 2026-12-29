# Backend split audit, 2026-12-23 (main 647fa0eab)
Reproduce: from the repo root, `python3 backend-split-coupling.py`; `python3 scripts/dev/impact.py --rev origin/main --commits 300`.
Production code only (tests, comments, strings removed): 9.3 MB, 400 modules. Handlers 4.3, services 3.7, rest 1.3.

- One dependency cycle holds 260 modules = 81% of the code (61 handler modules, 172 services).
- It is closed by 307 references from services up into the API layer (oci_v2 64, api::validation 39, api mod 29, proxy_helpers 23, mw auth 17, maven 16, handlers mod 14, rpm 11, tracing 11 ...). The repo's ratchet counts 266 (no `super::` paths, counts groups differently). Plus config 36, error 13, telemetry 8, formats 1, db 1 upward refs.
- With those upward refs gone: largest cycle 29% (48 handlers), then services 27% (98 modules).
- Handler to handler: 1421 refs (handlers mod 507, repositories 155, proxy_helpers 143, proxy_scan_archive 116, publish_quota 86).
- impact.py today: siblings v3 test-build median 55.9%, 16.3% of commits <=25% (3 Dec: 49.9 / 20.3; gate 50 / 35). Worse than at the decision. 25% of commits rebuild everything (lockfile, manifests, .sqlx).
- 119 open PRs touch backend/src: path-anchored crates, no file moves.
- Release compile, 4 CPUs, no swap: 29m20s and 21 GB (codegen-units 1), 18m15s and 21 GB (16; binary +34%).
- Earlier record: #6736 (rev 2), #6741, #6761, #6762 (recipe). G1 judged the edit/test loop only, not release memory. Stacked prototype: test build +32% wall, 41.6 GiB; leaves: no gain.

---
section: Fixed
issues: [#4182]
---
- **The backend raises its open-file soft limit to the hard limit at startup, and counts the 503s its global concurrency backstop answers** (#4182). A container starts with an open-file soft limit of 1024 (Docker 25+, containerd 2), and the backend kept it. Under a fleet of 8 or 24 parallel conda installers it ran out of descriptors: `accept` failed with `Too many open files` and package downloads answered 500 because the stored file could not be opened. The process now lifts the soft limit to the hard one (capped at 1,048,576 when the hard limit is unlimited), logs both values, and reports the result in the new `ak_process_open_files_limit` gauge.

  The `GLOBAL_MAX_CONCURRENCY` backstop and the global request timeout answered `503` without counting it anywhere, so a shed fleet looked like an unexplained 5xx rate: 44,000 of the 49,000 5xx in a 24-installer run were these. They are now counted in `ak_http_requests_shed_total{reason="global_concurrency"|"request_timeout"}`.

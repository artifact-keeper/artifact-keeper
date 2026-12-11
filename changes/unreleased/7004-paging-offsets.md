---
section: Fixed
issues: [#7004]
---
- **List endpoints no longer wrap or fail on out-of-range paging values** (#7004). Handlers that computed `(page - 1) * per_page` by hand now share one proven calculation (`ak_gates::bounds`). A very large `page` could wrap to a wrong offset in 32-bit arithmetic; `page=0` on the scan and finding listings reached the database as a negative offset and answered 500, and is now read as page 1; `per_page=0` on the migration listings divided by zero, and is now read as 1. Defaults and maximum page sizes are unchanged.

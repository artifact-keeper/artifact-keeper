---
section: Fixed
issues: [#7004]
---
- **List endpoints no longer wrap or fail on out-of-range paging values** (#7004). Handlers that computed `(page - 1) * per_page` by hand now share one proven calculation (`ak_gates::bounds`). A very large `page` could wrap to a wrong offset, and now lists nothing. On the scan, finding and migration listings a `page` of 0 or less reached the database as a negative offset and answered 500; it is now read as page 1. On the scan and finding listings `per_page=0` still answers an empty page with the real total, and a negative `per_page`, which answered 500, now does the same. On the migration listings `per_page=0` divided by zero and a negative one answered 500; both are now read as 1, and a very large `per_page` no longer overflows `total_pages`. Defaults and maximum page sizes are unchanged.

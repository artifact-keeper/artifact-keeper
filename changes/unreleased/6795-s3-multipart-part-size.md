---
section: Added
issues: [#6795]
---
- **S3 uploads can use larger parts and more parts at once** (#6795). Streamed uploads to S3 used 5 MiB parts with at most 4 in flight, so one upload never had more than 20 MiB moving whatever the link could carry. `S3_MULTIPART_PART_SIZE` sets the smallest part (5 MiB to 5 GiB, the part size still doubles from it as an upload grows) and `S3_MULTIPART_MAX_IN_FLIGHT_PARTS` the parts sent at once (1 to 16). Both default to the previous values. Each upload holds up to part size x (parts in flight + 1) in memory, and the backend logs the values it uses at startup.

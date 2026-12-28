---
section: Changed
issues: [#7529, #7549]
---
- **Four tests no longer fail at random** (#7529, #7549). They depended on the order of database rows, live DNS, or what other tests were doing at the same moment. Only test code changed.

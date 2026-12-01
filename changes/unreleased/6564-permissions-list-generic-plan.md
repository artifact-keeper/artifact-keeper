---
section: Performance
issues: [#6564]
---
- **Paging `GET /api/v1/permissions` is fast again with several thousand rules** (#6564). Since 1.12.0 the page and its total hide rules whose principal was deleted with two correlated `EXISTS` subqueries inside an `OR`. Under PostgreSQL's generic plan, which a prepared statement switches to after a few executions, they ran once per rule. Both queries now test the user and group joins they already carry. On 6500 rules, a generic plan of the page query went from 855 ms to 8 ms, with the same rows

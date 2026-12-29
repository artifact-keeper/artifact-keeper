---
section: Added
issues: [#5844]
---
- **The user and group lists sort on the server** (part of #5844). `GET /api/v1/users` takes `sort_by` (`username`, `email`, `display_name`, `auth_provider`, `created_at`) and `GET /api/v1/groups` takes `sort_by` (`name`, `member_count`, `created_at`), both with `sort_order` (`asc` or `desc`). A sort now orders every page, where the web UI sorted only the rows it had loaded. An unknown `sort_by` or `sort_order` answers 400.

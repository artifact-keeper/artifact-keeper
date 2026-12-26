---
section: Fixed
issues: [#7430]
risk: low
migration: online
affects: [api, web-ui]
action_required: false
---
- **Restarting after an admin password reset no longer re-locks the instance as "initial setup" or replaces the temporary password** (#7430). Password resets, forced changes and password expiry reuse `users.must_change_password`, which first-boot setup also used to arm the API-wide gate and regenerate `<STORAGE_PATH>/admin.password` when the file was missing. First-boot completion is now recorded in its own database marker, backfilled for existing installations on upgrade, so a pending password change on `admin` afterwards affects only that account and never blocks the registry or overwrites its credential at restart.

---
section: Fixed
issues: [#7430]
risk: low
migration: online
affects: [api, database]
action_required: false
---
- **A restart no longer locks the whole instance because the built-in `admin` has a password change pending** (#7430). After another admin had reset the password of `admin` or forced a change, or after the password had expired, the next restart took that for an initial setup nobody had finished: almost every request got `403 SETUP_REQUIRED`, anonymous pulls included, and when `admin.password` was no longer in the storage folder the restart also replaced the password that had just been handed out. The same happened while `ADMIN_PASSWORD` held a well-known default that the admin had long replaced, and reactivating an `admin` whose password had been reset locked the instance without a restart. The initial setup is now recorded separately, in `users.setup_pending` (migration 497). Any other pending change is enforced at the sign-in of `admin` alone, and a restart leaves its password as it is. A replica that starts at the very moment the setup is finished on another one no longer replaces the new password either.

  A setup that was never finished stays locked, also across this upgrade: the migration marks an `admin` that still has the password it was created with, unless there is another local admin, or `admin` has signed in and there is a repository, neither of which can be created on a locked instance. Any other instance that is locked opens with the upgrade. If a restart had already replaced the password of `admin`, the valid one is in `admin.password` in the storage folder. Setting only `must_change_password` in the database no longer makes a restart generate a password for `admin`; `docs/two-factor-and-passwords.md` describes how to get back in when it is lost.

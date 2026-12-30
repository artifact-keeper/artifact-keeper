---
section: Security
issues: [#7524]
risk: breaking
migration: none
affects: [scanning]
action_required: true
---
- **The bundled Dependency-Track no longer has a built-in admin password, and its ports are published on `127.0.0.1` only** (#7524, GHSA-69f9-mff2-rqmg). This concerns `docker-compose.yml` with the opt-in `dtrack` profile, including installs made with `scripts/install.sh` and `AK_DTRACK=1`. Stacks without that profile are not affected. `DEPENDENCY_TRACK_ADMIN_PASSWORD` has no default any more, and the installer generates one. The Dependency-Track API (8092) and its optional UI (8093) are reachable from the Docker host only, and the API accepts browser requests from `http://localhost:8093` only.

  Upgrade: if you run the `dtrack` profile and never set `DEPENDENCY_TRACK_ADMIN_PASSWORD`, take the new `docker-compose.yml` and `docker/init-dtrack.sh` (a newer image alone changes nothing), put a private value of letters and digits in `.env` (for example the output of `openssl rand -hex 24`), and run `docker compose --profile dtrack up -d`. `dtrack-init` then replaces the old password; the API key Artifact Keeper uses stays the same. Until you set it the stack keeps starting and `dtrack-init` logs a warning. A password you changed in Dependency-Track yourself is never replaced. If port 8092 was reachable from other machines, also check the users, teams and API keys in Dependency-Track and remove any you do not recognise. A fresh install with the profile and no value stops at `dtrack-init` with an error that names the variable. If you opened 8092 or 8093 from another machine, use an SSH tunnel or put your own proxy in front.

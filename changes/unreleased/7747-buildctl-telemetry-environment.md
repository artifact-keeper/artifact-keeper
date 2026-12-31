---
section: Security
issues: [#7747]
risk: low
migration: none
affects: [docker]
action_required: false
---
- **Image builds no longer pass the server's OpenTelemetry settings to `buildctl`** (#7747). `buildctl` inherited the `OTEL_*` variables, and with a malformed `OTEL_EXPORTER_OTLP_HEADERS` it printed the faulty entry, which can hold the collector's credential, into the build log that everyone who can see the repository can read. The variables are now removed for `buildctl`, so its own trace spans no longer reach the collector. The server's telemetry is unchanged.

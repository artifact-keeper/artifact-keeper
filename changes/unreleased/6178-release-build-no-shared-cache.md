---
section: Security
issues: [#6178]
---
- **Release binaries are no longer built from a restored build cache** (#6178). The release workflow's `build-binaries` job restored the Rust build cache that `release-cli-caches.yml` saves on `main`, and linked what it restored into the binaries it signs. Any job that runs on `main`, and every build script it compiles, can write any cache key in that scope, so the restored artifacts were not provably the output of reviewed code. Each release leg now compiles from scratch, which adds roughly 27-30 minutes on Linux and Windows and 54-69 minutes on macOS, inside the existing job timeouts.

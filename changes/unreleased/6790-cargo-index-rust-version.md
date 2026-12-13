---
section: Fixed
issues: [#6790]
---
- **Cargo's MSRV-aware resolver now sees the minimum Rust version of hosted crates** (#6790). The sparse index wrote it as `rust-version`, the `Cargo.toml` spelling, while the index format and index.crates.io use `rust_version`. Cargo ignored the unknown key and resolved to the newest version even when it needs a newer toolchain, so a build on Rust 1.88 picked a crate that requires 1.89. Index lines are built from the stored publish metadata, so every hosted crate, and every Local member of a Virtual, serves the right key from this release on without a republish. Remote indexes pass through unchanged and were not affected. Contributed by @nicola-preda.

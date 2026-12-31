---
section: Security
issues: [#7747]
risk: none
migration: none
affects: [storage, s3, gcs, alpine, conda_native, hex]
action_required: false
---
- **RSA signing uses blinding** (#7747). The private-key operation is now randomized for repository metadata signatures (Alpine, Conda, Hex), Google Cloud Storage tokens and signed URLs, and CloudFront signed URLs, so that signing times cannot be used to learn about the key (RUSTSEC-2023-0071). The signatures are byte for byte the same as before, and no key needs to be replaced. OpenPGP signatures are made by another library and are not covered.

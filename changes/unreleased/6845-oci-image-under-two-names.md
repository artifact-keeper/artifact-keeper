---
section: Fixed
issues: [#6845]
risk: low
migration: online
affects: [docker, web-ui, database]
action_required: false
---
- **The same image under two names in one OCI repository is sized once and a deleted name leaves the Packages listing** (#6845). The package size of a multi-arch tag, recorded at push, and the tag size in the Artifacts tab grouped by tag summed each child manifest once per image name holding it (two names showed twice the size, three names three times), and an image whose artifacts were all deleted stayed in the Packages listing while another name held its index digest. Each child manifest now counts once, also across the members of a Virtual, and in an OCI repository a package is live only while a live artifact of its own image backs it. Pulls were not affected.
  **Migration 482** recomputes the recorded size of every multi-arch tag in an OCI repository from its live child manifests, each counted once, and lowers a recorded size that is a whole multiple of it, the shape the double count left. It runs at boot in batches, the previous release can run on top of it. A size off by another amount (some child manifests held by more names than others) stays until the tag is pushed again. Contributed by @nicola-preda.

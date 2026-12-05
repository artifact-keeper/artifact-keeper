---
section: Fixed
issues: [#6858]
---
- **The nightly Scheduled Tests image build no longer runs out of memory, and a failed nightly files its issue again** (#6858). The nightly `backend-image` job now has the same 12 GiB swapfile and buildkitd memory cap as ci.yml's image build (#6242). `nightly-e2e` also checks out before it checks for the image, so its failure notification can load its script.

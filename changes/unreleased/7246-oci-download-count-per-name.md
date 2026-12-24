---
section: Fixed
issues: [#7246]
---
- **An OCI image under two names in one repository counts each name's own pulls** (#7246). A pull was recorded on whichever row of the manifest came first, and a package's download count summed every row with its digest, so each name showed the pulls of all of them. A pull now lands on the pulled image's row and a package counts only its own image's rows, for hosted and Remote repositories. Pulls recorded before the upgrade stay where they landed.

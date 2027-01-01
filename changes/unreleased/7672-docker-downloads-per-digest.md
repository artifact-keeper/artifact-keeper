---
section: Fixed
issues: [#7672]
risk: low
migration: none
affects: [docker]
action_required: false
---
- **The download count of a container package no longer grows with the number of tags on an image** (#7672). Every tag reports the pulls of the image it names, and the package added those numbers up, so one pull of an image with four tags counted four times. The package total now counts each image once. The number next to a tag is unchanged: it is the pulls of that image, because a pull by digest names no tag, so the package total can be lower than the sum over its tags. Counts are computed when they are read, so existing packages show the right number at once. Other formats are unchanged.

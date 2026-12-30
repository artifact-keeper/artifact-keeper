---
section: Fixed
issues: [#6836]
---
- **A repository's security score no longer overflows at very large finding counts** (#6836). The score was 100 less a weighted penalty computed in 32-bit arithmetic, so a count in the tens of millions wrapped round and could produce a high score and grade for a repository full of critical findings. It is now computed without overflow (`ak_gates::bounds::security_score`), and a Kani proof checks, for every count, that the score stays in 0 to 100, that any critical finding caps it at 75, and that another finding never raises it.

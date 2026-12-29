# Panel brief: how should the artifact-keeper backend be structured?

You are one of six independent experts. Each has a different lens. Reach your own view; do not look for anyone else's.

## The problem
artifact-keeper is an open source package registry (npm, Maven, PyPI, containers and about 40 more formats). The backend is one very large Rust crate shipped as one binary. Builds and tests are slow and memory hungry. The goal is decoupled code and faster builds, without slowing the server, duplicating code or giving parts artificial names, in one repository and without separate versions per part. Every option below still ships ONE binary.

## Options (rank all; you may propose F)
- A. Stay one crate; tune the build (codegen units, linker, profiles, caching).
- B. Coarse split: 4 crates.
- C. Untangle shared code first, extract only a shared core crate, measure, and continue only while each step pays.
- D. Grouped split: about 24 crates, one per package family (npm, maven, pypi, nuget, conda, containers; small formats grouped by kind).
- E. S layout: 11 larger crates, formats in 2 crates.
- F. Something else, or a combination. Be specific.

## Measurements (script-generated prototype on public main 647fa0eab, 4 CPUs)
| | Today | B | E | D |
|---|---|---|---|---|
| Release build | 47m25s | 38m50s (no async fix) | 21m56s | 26m54s |
| Peak memory, release | 19.8 GB | 14 GB | 12.6-15.5 GB | 7.1-9.2 GB |
| Full test build * | 13m49s | not measured | 7m54s | 9m23s |
| Peak memory, test build * | 30 GB | not measured | 15.4 GB | 8.1 GB |
| Test rebuild after npm edit * | 16m39s | - | 2m11s | 1m18s |
| ... after service edit * | 13m59s | - | 5m18s | 7m52s |
| ... after proxy edit * | 14m06s | - | 7m07s | 8m51s |
| ... after core edit * | 13m09s | - | 7m54s | 9m45s |
| Replay of last 20 backend commits, average * | 12m50s (5 timed) | - | 5m19s | 5m41s |
| Program size | 143 MB | 158 MB | 173 MB | 201 MB |
| Compressed | 50 MB | - | 61 MB | 71 MB |
| Memory (RSS) after 20k requests | 92 MB | - | 112 MB | 117 MB |
| Extra CPU per request | - | - | 0.0-0.5% | 0.3-0.9% |

\* measured with a heavier async fix (about 1,765 functions boxed, cost about 4% CPU per request, since dropped); the E and D release, size and speed figures use a light fix (83 functions).

- Release profile: lto = "thin", codegen-units = 1. On an already split layout, changing only the final crate from 1 to 4 codegen units took it from 29m20s to 15m24s and 143 to 160.5 MB. Server speed with that setting was not measured, and it was not measured as a full build of today's layout.
- Size growth: cross-crate `async fn` bodies are compiled again in each crate that polls them. Source is not duplicated.
- Only 4 of the 20 replayed commits got the very large savings; 16 touch shared code.
- About 3.4% of the code can leave the big crate untouched; one dependency cycle holds about 81% of it.
- All 24,576 unit tests keep their names in the split prototypes.

## Return (about 600 words at most)
1. Vote: rank A-F, with confidence (low/medium/high) in your first place.
2. The 3-5 facts that decided it, each marked measured / read in code or history / from a source (link) / judgement. Challenge any number in this brief you find weak.
3. The strongest argument against your own first choice.
4. The one cheapest experiment that could change your vote, and which result would.
5. Concrete first three steps, naming files or modules.

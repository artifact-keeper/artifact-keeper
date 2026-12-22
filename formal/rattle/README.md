# Rattle proofs (experimental)

Machine-checked proofs about Maven version ordering, written in the proof
language of [Rattle](https://github.com/anthropics/rattle) and checked by its
proof assistant, AnTT. They back the fix for #7429.

This is an experiment. Rattle is published as unmaintained and runs on x86-64
Linux only, so nothing in the build or the release depends on it. If it stops
being worth keeping, delete this directory, the `rattle` job in
`.github/workflows/formal.yml`, and the test `matches_the_rattle_model` in
`backend/src/formats/maven_version.rs`, which includes `Reference.antt` and does
not compile without it.

## What is proved

| File | Claim |
|---|---|
| `Canonical.antt` | Once versions are sorted by their text, whatever is computed next, such as `<latest>`, cannot depend on the order they arrived in. Any number of versions. |
| `Canonical.antt` | Sorting by insertion keeps every version and invents none, whatever the comparison says |
| `Cycle.antt` | Maven's own order has a cycle: `1 < 1.0.sp < 1-0.rc < 1` |
| `Laws.antt` | Swapping two versions flips the answer, for every pair |
| `Numbers.antt` | On dotted numbers (`1.2.3`), of any length, the order is transitive |
| `Reference.antt` | The model gives the backend's answer on all 3,025 pairs of 55 reference versions |

## What is not proved

- These are proofs about a model of `backend/src/formats/maven_version.rs`, not
  about the Rust. `Reference.antt` ties the two together on 55 versions, and the
  Rust test `matches_the_rattle_model` fails if the Rust moves away from it.
- `Canonical.antt` takes the text order's laws as its hypothesis
  (`IsTextOrder`). That Rust's `String` order satisfies them is assumed.
- Parsing version strings is not modelled.
- Transitivity is not proved for versions with qualifiers, such as `1.0-rc1`.

`../kani/maven-order` covers the other side: the Rust that ships, with any
comparison at all, for lists of four versions.

## Checking

```bash
formal/rattle/check.sh
```

The first run builds the proof checker, which takes several minutes. After that
a check takes seconds. The script also breaks the proofs in four ways and
requires each to be rejected. CI runs the same script.

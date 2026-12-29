# Version constraints in curation rules

A curation rule's `version_constraint` is `*` (every version), `= V`, `>= V`,
`> V`, `<= V`, `< V`, or a bare `V`, which means `= V`. A rule holds one
constraint; ranges such as `>= 1.0, < 2.0` are not supported.

Versions are compared with the ordering of the repository's ecosystem:

| Repository format | Ordering |
|---|---|
| PyPI, Poetry, Jupyter | PEP 440 |
| npm, Yarn, pnpm, Bower, Cargo, VS Code | SemVer precedence |
| Conda | conda |
| Maven, Gradle | Maven `ComparableVersion` |
| NuGet, Chocolatey, PowerShell | NuGet |
| Debian | dpkg |
| RPM | rpm, except for a missing epoch, see below |

Gradle repositories get Maven's order, which is not in every case the order of
Gradle's own resolver.

## Pre-releases

A pre-release sorts below its release if it is written the way the format expects:

| Format | Pre-release of 2.0.0 | Rule that includes it | Rule from the first pre-release |
|---|---|---|---|
| npm, Yarn, pnpm, Bower, Cargo, VS Code, NuGet | `2.0.0-rc.1` | `>= 2.0.0-rc.1` | `>= 2.0.0-0` |
| Maven, Gradle | `2.0.0-rc1` | `>= 2.0.0-rc1` | `>= 2.0.0-alpha` |
| Debian, RPM | `2.0.0~rc1-1` | `>= 2.0.0~rc1` | `>= 2.0.0~` |

`< 2.0.0` covers these and `>= 2.0.0` does not.

**On Debian and RPM, text after the last `-` is the revision or release, not a
pre-release.** `>= 2.0.0` covers `2.0.0-rc.1` and `2.0.0-0.1.rc1` there, and
`< 2.0.0` does not. To cover an RPM that names its pre-release only in the
release, such as `4.0.0-0.1.rc1`, write `< 4.0.0-1`.

**Maven knows only some pre-release names**: `alpha`, `beta`, `milestone`, `rc`,
`cr` and `snapshot`, and `a`, `b` and `m` before a number. It sorts any other
word above the release, so `< 2.15.0` does not cover `2.15.0-pr1`,
`2.15.0-preview` or `2.15.0-EA`. Add a rule for that exact version
(`= 2.15.0-pr1`).

## Epoch and release (RPM and Debian)

An RPM rule is compared with the package's epoch, version and release. A part
the constraint leaves out is not compared:

| RPM constraint | Covers |
|---|---|
| `< 4.0.0` | every version below 4.0.0, whatever its epoch |
| `< 0:4.0.0` | versions below 4.0.0 with epoch 0, or no epoch |
| `< 1:4.0.0` | every package with epoch 0, and versions below 4.0.0 with epoch 1 |
| `<= 4.0.0-1` | 4.0.0 up to release `1`, and every version below 4.0.0. Not `4.0.0-1.el9`, which is above release `1`: write `<= 4.0.0-1.el9` |
| `= 1.24.0` | every release of 1.24.0 |
| `= 1.24.0-1.el9` | that release, whatever its epoch |

**This differs from rpm**, which reads a missing epoch as epoch 0. Write `0:` to
mean epoch 0.

On Debian a missing epoch is epoch 0, as in dpkg: `< 10.0` does not cover
`1:2.0-1`. Write `< 1:10.0` for a package with epoch 1. A constraint without a
revision is below every revision of that version, so `= 3.5.4` does not match
`3.5.4-1`.

## Targets that are not a version

A `v` before the number is ignored (`< v2.0.0` is `< 2.0.0`), except on Debian
and Conda. A package version that starts with a `v`, such as `v3.0`, is read the
same way: `>= 2.0` covers it.
Any other target that is not a version, such as `2.x`, `2.*`, a range or
`latest`, is compared segment by segment, without the format's rules, as it was
before. Do not rely on it: write `< 3.0.0` instead of `< 2.x`. The same goes for
a numbered rule on a package whose version is a word, such as `r09` or
`Finchley.SR2`. Conda repositories follow conda's own matching here.

## Upgrading to the ecosystem orderings

Maven, NuGet, Cargo, VS Code, Bower, Debian and RPM rules used a generic order
before. Review the rules on these repositories that have a version constraint. The
first matching rule decides, so an allow rule that covers more can also hide a
block rule after it.

In this table `X` is a version.

| Existing rule | What changes | What to do |
|---|---|---|
| block `< X`, `<= X` | also covers pre-releases of X | nothing |
| block `>= X`, `> X` | no longer covers pre-releases of X | start at the first pre-release, see above |
| allow `>= X`, `> X` | no longer admits pre-releases of X | name the pre-release to keep it |
| allow `< X`, `<= X` | now admits pre-releases of X | put a block rule for them before it |
| `< X-rc1`, `<= X-rc1` (Debian, RPM: `X~rc1`) | no longer covers X itself | use `<= X` to cover the release |
| `< X-rc2`, `<= X-rc2` on Maven (Debian, RPM: `X~rc2`) | no longer covers later pre-releases such as `X-rc10`: numbers in labels are compared by value | check the bound |
| `< v2.0.0`, `<= v2.0.0` on Maven, RPM, NuGet, Cargo, VS Code | means 2.0.0, so it no longer covers 3.0. Before, it covered every version that starts with a number | check the bound |
| `>= 2.0`, `> 2.0`, not on Debian or Conda | a package version with a `v` is read as its number: `v1.9` is no longer covered, nor `v2.0` by `> 2.0`. Before, both rules covered every version with a `v` | check the bound |
| RPM `<= 4.0.0-1`, `< 4.0.0-1` | no longer covers newer releases of 4.0.0, nor `4.0.0-1.el9` | write the full release, `<= 4.0.0-1.el9`, or leave it out to cover them all, `<= 4.0.0` |
| RPM `< 1:4.0.0`, `<= 1:4.0.0` | covers what it says. Before, it covered every version | check the bound |
| RPM `< 0:4.0.0`, `<= 0:4.0.0`, `= 0:4.0.0` | no longer covers packages with epoch 1 or more | leave out the epoch to cover them all |
| RPM allow `>= 4.0.0-1`, `>= 1:4.0.0` | now matches; before, it missed 4.0.0 or every version | check that you want it |
| Maven `> X` | no longer covers `X.Final`, `X.GA` and `X.RELEASE`, which are equal to X | use `>= X` |
| Maven `>= X.1`, `> X.1` | no longer covers a word in that place, such as `X.Beta1` or `X.redhat-1` | start at a lower version |
| `= 1.0.1`, `>= 1.0.1`, `<= 1.0-1` on Maven and NuGet | `1.0-1` and `1.0.1` are no longer equal (NuGet: `1.0.0-1` and `1.0.0.1`) | name the exact version |
| `> 1.0.0` on NuGet, Cargo, VS Code | no longer covers `1.0.0+build`: build metadata is ignored | use `>= 1.0.0` |
| `= 1.0.0+build` on NuGet, Cargo, VS Code | also covers `1.0.0` and any other build of it | nothing |
| Debian `= 1.0-1-0` and other versions that mix `-` and `.` | `1.0-1-0` and `1.0.1-0` are no longer equal: the last `-` starts the revision | name the exact version |
| `> 1.0.1`, or `< 1.0a`, on Debian and RPM | a letter after a number no longer sorts above the next part: `1.0a` is now below `1.0.1` | check rules on versions with letters or unusual signs |

RPM and Debian packages are decided when the repository syncs, and a decision is
kept: only `pending` packages are evaluated again. **A pre-release that was
approved before the upgrade stays approved and available**, also when a block rule
now covers it. List the approved packages, and block those with
`POST /api/v1/curation/packages/bulk-block`.

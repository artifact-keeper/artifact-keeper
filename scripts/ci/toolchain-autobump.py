#!/usr/bin/env python3
"""Move the pinned Rust toolchain and the pinned CI cargo tools to their latest
stable releases, in every place that has to agree.

WHY
rust-toolchain.toml pins the compiler (#3551) and check-toolchain-pin.sh keeps
the workflows' `toolchain:` inputs and .clippy.toml's msrv in step with it.
Dependabot covers Cargo.lock, Docker base images and action shas, but it does
not read rust-toolchain.toml, `toolchain:` inputs, Dockerfile RUST_VERSION
ARGs, or the `tool: name@X.Y.Z` pins taiki-e/install-action takes (#6178). A
pin nobody moves falls years behind; this script is the mover, and the daily
toolchain-autobump.yml workflow turns its diff into one pull request.

WHAT IT REWRITES
  rust-toolchain.toml              channel = "X.Y.Z"
  .clippy.toml                     msrv = "X.Y.Z"
  .github/workflows/*.yml          `toolchain: X.Y.Z` inputs
  docker/Dockerfile.backend        ARG RUST_VERSION=X.Y.Z (rustup, full version)
  docker/Dockerfile.backend.*      ARG RUST_VERSION=X.Y   (official rust image
                                   tag), only when rust:X.Y-<suffix> exists
  .github/workflows/*.yml          `tool:` entries name@X.Y.Z, and
                                   `cargo install <crate> ... --version X.Y.Z`
  docker/Dockerfile.backend*       CARGO_CHEF_VERSION, CARGO_AUDITABLE_VERSION
                                   and the per-arch cargo-auditable sha256s

It never touches prose (comments, CHANGELOG, docs), Cargo.lock, or the
mirrored test-client image (mirror-images.yml / docker-compose.test.yml),
which only exists after the mirror workflow has published it.

SAFETY RULES
  * The toolchain only moves forward, and only when every image tag the
    Dockerfiles will pull for it is published. Otherwise it stays put and the
    tool pins still move.
  * A tool installed through taiki-e/install-action only moves to a version
    that install-action's manifest at the pinned sha knows, so the bump cannot
    ask the action for a release it cannot fetch.
  * cargo-auditable moves in the Dockerfiles and the workflows together (they
    must match, see Dockerfile.backend), and only when the release publishes
    the musl tarball checksums the Dockerfiles verify.

Usage:
  scripts/ci/toolchain-autobump.py [--dry-run] [--summary FILE]
  scripts/ci/toolchain-autobump.py --versions-json FILE   # offline (tests)

--versions-json takes {"rust": "X.Y.Z", "crates": {"name": "X.Y.Z"},
"auditable_sha256": {"x86_64": "...", "aarch64": "..."}} and skips every
network lookup (image tags and install-action manifests are assumed present).

Exit: 0 whether or not anything changed (see the `changed=` line on stdout),
1 on an error.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import urllib.error
import urllib.request
from pathlib import Path

USER_AGENT = "artifact-keeper-toolchain-autobump (+https://github.com/artifact-keeper/artifact-keeper)"
STABLE_MANIFEST = "https://static.rust-lang.org/dist/channel-rust-stable.toml"
INSTALL_ACTION = "taiki-e/install-action"

VERSION_RE = re.compile(r"^\d+\.\d+\.\d+$")


def vkey(v: str) -> tuple[int, ...]:
    return tuple(int(p) for p in v.split("."))


def newer(candidate: str, current: str) -> bool:
    return vkey(candidate) > vkey(current)


# --------------------------------------------------------------------------- #
# Lookups
# --------------------------------------------------------------------------- #
class Online:
    """Live lookups. Every call is a GET with a descriptive User-Agent."""

    def _get(self, url: str, accept: str | None = None) -> bytes | None:
        req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
        if accept:
            req.add_header("Accept", accept)
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                return r.read()
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return None
            raise

    def rust_stable(self) -> str:
        body = self._get(STABLE_MANIFEST)
        if body is None:
            raise RuntimeError(f"{STABLE_MANIFEST} returned 404")
        text = body.decode()
        m = re.search(r'^\[pkg\.rust\]\s*\nversion\s*=\s*"(\d+\.\d+\.\d+)', text, re.M)
        if not m:
            raise RuntimeError("could not find [pkg.rust] version in the stable channel manifest")
        return m.group(1)

    def crate_latest(self, name: str) -> str | None:
        body = self._get(f"https://crates.io/api/v1/crates/{name}")
        if body is None:
            return None
        v = json.loads(body)["crate"].get("max_stable_version")
        return v if v and VERSION_RE.match(v) else None

    def install_action_versions(self, sha: str, tool: str) -> list[str] | None:
        """Versions install-action at `sha` can install for `tool`, or None
        when it has no manifest for it (it then falls back to cargo-binstall,
        which takes any published version)."""
        body = self._get(f"https://raw.githubusercontent.com/{INSTALL_ACTION}/{sha}/manifests/{tool}.json")
        if body is None:
            return None
        return [k for k in json.loads(body) if VERSION_RE.match(k)]

    def image_tag_exists(self, repo: str, tag: str) -> bool:
        return self._get(f"https://hub.docker.com/v2/repositories/library/{repo}/tags/{tag}") is not None

    def auditable_sha256(self, version: str) -> dict[str, str] | None:
        out = {}
        for arch in ("x86_64", "aarch64"):
            url = (
                "https://github.com/rust-secure-code/cargo-auditable/releases/download/"
                f"v{version}/cargo-auditable-{arch}-unknown-linux-musl.tar.xz.sha256"
            )
            body = self._get(url)
            if body is None:
                return None
            m = re.match(r"\s*([0-9a-f]{64})\b", body.decode())
            if not m:
                return None
            out[arch] = m.group(1)
        return out


class Offline:
    """Fixed answers from a JSON file, for tests. No network."""

    def __init__(self, path: str):
        self.data = json.loads(Path(path).read_text())

    def rust_stable(self) -> str:
        return self.data["rust"]

    def crate_latest(self, name: str) -> str | None:
        return self.data.get("crates", {}).get(name)

    def install_action_versions(self, sha: str, tool: str) -> list[str] | None:
        return None

    def image_tag_exists(self, repo: str, tag: str) -> bool:
        return True

    def auditable_sha256(self, version: str) -> dict[str, str] | None:
        return self.data.get("auditable_sha256")


# --------------------------------------------------------------------------- #
# Rewriting
# --------------------------------------------------------------------------- #
class Repo:
    def __init__(self, root: Path):
        self.root = root
        self.files: dict[Path, str] = {}
        self.original: dict[Path, str] = {}
        self.changes: list[str] = []

    def read(self, rel: str | Path) -> str:
        p = self.root / rel
        if p not in self.files:
            self.files[p] = self.original[p] = p.read_text()
        return self.files[p]

    def sub(self, rel: str | Path, pattern: str, repl, flags=re.M) -> int:
        text = self.read(rel)
        new, n = re.subn(pattern, repl, text, flags=flags)
        self.files[self.root / rel] = new
        return n

    def workflows(self) -> list[Path]:
        d = self.root / ".github" / "workflows"
        return sorted(p.relative_to(self.root) for p in list(d.glob("*.yml")) + list(d.glob("*.yaml")))

    def dockerfiles(self) -> list[Path]:
        return sorted(p.relative_to(self.root) for p in (self.root / "docker").glob("Dockerfile.backend*"))

    def changed_files(self) -> list[Path]:
        return [p for p, t in self.files.items() if t != self.original[p]]

    def write(self) -> None:
        for p in self.changed_files():
            p.write_text(self.files[p])


def current_toolchain(repo: Repo) -> str:
    m = re.search(r'^\s*channel\s*=\s*"([^"]+)"', repo.read("rust-toolchain.toml"), re.M)
    if not m or not VERSION_RE.match(m.group(1)):
        raise RuntimeError("rust-toolchain.toml has no X.Y.Z channel; check-toolchain-pin.sh would fail too")
    return m.group(1)


def image_tags_needed(repo: Repo, new_mm: str) -> list[tuple[str, str]]:
    """The official rust image tags the Dockerfiles will pull at new_mm."""
    tags = []
    for df in repo.dockerfiles():
        text = repo.read(df)
        if not re.search(r"^ARG RUST_VERSION=\d+\.\d+$", text, re.M):
            continue
        for m in re.finditer(r"^FROM rust:\$\{RUST_VERSION\}-(\S+)", text, re.M):
            suffix = m.group(1)

            def expand(mm: re.Match) -> str:
                arg = re.search(rf"^ARG {mm.group(1)}=(\S+)", text, re.M)
                return arg.group(1) if arg else mm.group(0)

            tags.append(("rust", f"{new_mm}-" + re.sub(r"\$\{(\w+)\}", expand, suffix)))
    return tags


def bump_toolchain(repo: Repo, src) -> None:
    old = current_toolchain(repo)
    new = src.rust_stable()
    if not newer(new, old):
        print(f"toolchain: {old} is current (stable {new})")
        return
    old_mm, new_mm = old.rsplit(".", 1)[0], new.rsplit(".", 1)[0]
    missing = [f"{r}:{t}" for r, t in image_tags_needed(repo, new_mm) if not src.image_tag_exists(r, t)]
    if missing:
        print(f"toolchain: stable is {new} but {', '.join(missing)} is not published yet; keeping {old}")
        return

    repo.sub("rust-toolchain.toml", rf'^(\s*channel\s*=\s*"){re.escape(old)}(")', rf"\g<1>{new}\2")
    if (repo.root / ".clippy.toml").exists():
        repo.sub(".clippy.toml", rf'^(\s*msrv\s*=\s*")({re.escape(old)}|{re.escape(old_mm)})(")', rf"\g<1>{new}\3")
    for wf in repo.workflows():
        repo.sub(wf, rf"^(\s*toolchain:\s*[\"']?){re.escape(old)}([\"']?\s*(#.*)?)$", rf"\g<1>{new}\2")
    for df in repo.dockerfiles():
        repo.sub(df, rf"^(ARG RUST_VERSION=){re.escape(old)}$", rf"\g<1>{new}")
        repo.sub(df, rf"^(ARG RUST_VERSION=){re.escape(old_mm)}$", rf"\g<1>{new_mm}")
    repo.changes.append(f"Rust toolchain {old} -> {new}")


def install_action_sha(repo: Repo) -> str | None:
    for wf in repo.workflows():
        m = re.search(rf"uses:\s*{re.escape(INSTALL_ACTION)}@([0-9a-f]{{40}})", repo.read(wf))
        if m:
            return m.group(1)
    return None


def target_version(src, name: str, current: str, ia_sha: str | None, via_install_action: bool) -> str | None:
    latest = src.crate_latest(name)
    if not latest:
        return None
    if via_install_action and ia_sha:
        known = src.install_action_versions(ia_sha, name)
        if known is not None:
            ok = [v for v in known if vkey(v) <= vkey(latest)]
            if not ok:
                return None
            latest = max(ok, key=vkey)
    return latest if newer(latest, current) else None


def bump_tools(repo: Repo, src) -> None:
    ia_sha = install_action_sha(repo)

    # Collect every pinned tool and where it is pinned.
    tool_pins: dict[str, set[str]] = {}  # name -> current versions via install-action
    cargo_pins: dict[str, set[str]] = {}  # name -> current versions via cargo install
    for wf in repo.workflows():
        text = repo.read(wf)
        for m in re.finditer(r"^\s*tool:\s*(.+)$", text, re.M):
            for entry in m.group(1).split("#")[0].split(","):
                entry = entry.strip().strip("\"'")
                if "@" in entry:
                    name, ver = entry.split("@", 1)
                    if VERSION_RE.match(ver):
                        tool_pins.setdefault(name, set()).add(ver)
        for m in re.finditer(r"cargo install\s+([a-z0-9_-]+)\b[^\n]*?--version[ =]\"?(\d+\.\d+\.\d+)", text):
            cargo_pins.setdefault(m.group(1), set()).add(m.group(2))

    docker_args = {"cargo-chef": "CARGO_CHEF_VERSION", "cargo-auditable": "CARGO_AUDITABLE_VERSION"}
    docker_pins: dict[str, set[str]] = {}
    for df in repo.dockerfiles():
        for name, arg in docker_args.items():
            for m in re.finditer(rf"^ARG {arg}=(\d+\.\d+\.\d+)$", repo.read(df), re.M):
                docker_pins.setdefault(name, set()).add(m.group(1))

    names = sorted(set(tool_pins) | set(cargo_pins) | set(docker_pins))
    for name in names:
        currents = tool_pins.get(name, set()) | cargo_pins.get(name, set()) | docker_pins.get(name, set())
        current = min(currents, key=vkey)
        new = target_version(src, name, current, ia_sha, via_install_action=name in tool_pins)
        if not new:
            continue

        sums = None
        if name == "cargo-auditable" and name in docker_pins:
            sums = src.auditable_sha256(new)
            if not sums:
                print(f"{name}: {new} has no published musl checksums; keeping {current}")
                continue

        for old in sorted(currents, key=vkey):
            if not newer(new, old):
                continue
            for wf in repo.workflows():
                repo.sub(wf, rf"(^\s*tool:.*?\b{re.escape(name)}@){re.escape(old)}\b", rf"\g<1>{new}")
                repo.sub(
                    wf,
                    rf"(cargo install\s+{re.escape(name)}\b[^\n]*?--version[ =]\"?){re.escape(old)}\b",
                    rf"\g<1>{new}",
                )
            if name in docker_args:
                for df in repo.dockerfiles():
                    repo.sub(df, rf"^(ARG {docker_args[name]}=){re.escape(old)}$", rf"\g<1>{new}")
        if sums:
            for df in repo.dockerfiles():
                for arch, key in (("x86_64", "X86_64"), ("aarch64", "AARCH64")):
                    repo.sub(df, rf"^(ARG CARGO_AUDITABLE_SHA256_{key}=)[0-9a-f]{{64}}$", rf"\g<1>{sums[arch]}")
        old_txt = "/".join(sorted(currents, key=vkey))
        repo.changes.append(f"{name} {old_txt} -> {new}")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dry-run", action="store_true", help="report, write nothing")
    ap.add_argument("--summary", help="write a markdown list of the changes to this file")
    ap.add_argument("--versions-json", help="offline answers (tests)")
    ap.add_argument("--repo-root", default=os.environ.get("REPO_ROOT") or str(Path(__file__).resolve().parents[2]))
    args = ap.parse_args()

    repo = Repo(Path(args.repo_root))
    src = Offline(args.versions_json) if args.versions_json else Online()

    bump_toolchain(repo, src)
    bump_tools(repo, src)

    files = repo.changed_files()
    for c in repo.changes:
        print(f"  {c}")
    for p in files:
        print(f"  modified: {p.relative_to(repo.root)}")
    if not args.dry_run:
        repo.write()
    if args.summary:
        Path(args.summary).write_text("".join(f"- {c}\n" for c in repo.changes))
    print(f"changed={'true' if files else 'false'}")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:  # noqa: BLE001 - one line for the job log
        print(f"error: {e}", file=sys.stderr)
        sys.exit(1)

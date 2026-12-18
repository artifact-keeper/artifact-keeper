#!/usr/bin/env python3
"""The flaky-test quarantine, .config/quarantine.toml (#6172).

    quarantine.py check     validate the file (Check Rust runs this)
    quarantine.py exclude   nextest filterset for the blocking run:
                            every test except the live quarantined ones
    quarantine.py include   nextest filterset for the non-blocking run:
                            only the live quarantined ones (`none()` if none)
    quarantine.py report --base <ref>
                            annotate every entry added or extended since
                            <ref> (the pull request's base), and warn when
                            the same change touches backend/src

ci.yml's unit-test legs AND `exclude` with the leg's shard filter, then run
`include` in a step that cannot fail the job. The file's header says what
`check` refuses and why.

An entry past its `expires` date is no longer live: `exclude` and `include`
leave it out, so the test is blocking again, and `check` warns. A date never
turns a required check red on its own. Everything else `check` refuses is a
mistake in the file, and `exclude` refuses a malformed id too, so a bad
entry cannot reach a nextest filterset.
"""

import datetime
import os
import re
import subprocess
import sys

if sys.version_info < (3, 11):
    sys.exit("quarantine.py needs Python 3.11 or newer (tomllib)")
import tomllib  # noqa: E402

REPO = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
FIELDS = ("id", "issue", "owner", "added", "expires", "renewals")
# A nextest test name of the lib target: module path segments, then the fn.
ID_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(::[A-Za-z_][A-Za-z0-9_]*)+$")
# Tests that guard a security property are fixed, never quarantined. A
# best-effort name denylist, matched on any segment or `_`-separated word of
# the id (module or fn), stems included: it is defence in depth, not the
# control (that is review).
DENY = re.compile(
    r"(^|::|_)(auth\w*|oauth\w*|sso|saml|oidc|ldap|jwt|totp|mfa|tokens?|permissions?|rbac"
    r"|acl|access|security|signing|signatures?|crypto\w*|encrypt\w*|decrypt\w*|password\w*"
    r"|credentials?|secrets?|attest\w*|keys?|ssrf|csrf|cors|unauthori[sz]\w*|forbidden"
    r"|privilege\w*|sessions?|tenan\w*|traversal|admin\w*|scopes?|unauthent\w*|login\w*"
    r"|logout\w*|hmac|tls|certs?|certificates?|xss|injection|roles?|apikeys?|bypass\w*)(_|::|$)")


def load(path):
    with open(path, "rb") as fh:
        return tomllib.load(fh)


def today():
    env = os.environ.get("AK_QUARANTINE_TODAY")
    return datetime.date.fromisoformat(env) if env else datetime.date.today()


def live_ids(doc):
    """Ids of well-formed, unexpired entries. Exits 2 on a malformed id, so a
    bad entry can never be spliced into a filterset."""
    out = []
    for t in doc.get("test", []):
        tid = t.get("id")
        if not isinstance(tid, str) or not ID_RE.match(tid):
            sys.exit(f"quarantine: malformed id {tid!r} in .config/quarantine.toml")
        if DENY.search(tid):
            sys.exit(f"quarantine: {tid!r} is a security test; it cannot be quarantined")
        exp = t.get("expires")
        if isinstance(exp, datetime.date) and exp < today():
            continue
        out.append(tid)
    return out


def fn_in_module(test_id, src):
    """Whether `fn <name>` is in the source file its module path maps to:
    `a::b::tests::name` -> backend/src/a/b.rs or a/b/mod.rs (the test module
    may be inline in it), or backend/src/a/b/tests.rs when it is out of line:
    the deepest module path that names a file must hold the fn."""
    parts = test_id.split("::")
    name, mods = parts[-1], parts[:-1]
    pat = re.compile(r"\bfn\s+" + re.escape(name) + r"\s*[<(]")
    for cut in range(len(mods), 0, -1):
        base = os.path.join(src, *mods[:cut])
        for c in (base + ".rs", os.path.join(base, "mod.rs")):
            if os.path.isfile(c):
                with open(c, encoding="utf-8", errors="replace") as fh:
                    return bool(pat.search(fh.read()))
    return False


def check(doc, src):
    problems, warnings = [], []
    tests = doc.get("test", [])
    max_entries = doc.get("max_entries", 10)
    max_days = doc.get("max_lifetime_days", 30)
    max_renewals = doc.get("max_renewals", 2)
    if len(tests) > max_entries:
        problems.append(f"{len(tests)} quarantined tests, more than max_entries = {max_entries}: "
                        "fix some before adding more")
    seen = set()
    for n, t in enumerate(tests, 1):
        where = f"entry {n} ({t.get('id', 'no id')})"
        missing = [f for f in FIELDS if f not in t]
        if missing:
            problems.append(f"{where}: missing {', '.join(missing)}")
            continue
        if not isinstance(t["id"], str) or not ID_RE.match(t["id"]):
            problems.append(f"{where}: id must be a lib test's nextest name, module::path::fn")
            continue
        if DENY.search(t["id"]):
            problems.append(f"{where}: a security test (auth, tokens, SSO, crypto, permissions, "
                            "SSRF, admin, sessions ...) is fixed, never quarantined")
        if t["id"] in seen:
            problems.append(f"{where}: listed twice")
        seen.add(t["id"])
        if not isinstance(t["issue"], int) or t["issue"] <= 0:
            problems.append(f"{where}: issue must be an issue number")
        if not (isinstance(t["owner"], str) and t["owner"].startswith("@")):
            problems.append(f"{where}: owner must be a @team or @user handle")
        added, expires = t["added"], t["expires"]
        if not isinstance(added, datetime.date) or not isinstance(expires, datetime.date):
            problems.append(f"{where}: added and expires must be dates (YYYY-MM-DD)")
            continue
        if expires < today():
            warnings.append(f"{where}: expired on {expires}, so it is blocking again; fix the "
                            f"test (issue #{t['issue']}) and delete the entry")
        if (expires - added).days > max_days:
            problems.append(f"{where}: expires {expires} is {(expires - added).days} days after "
                            f"it was first quarantined ({added}); the limit is {max_days}")
        if not isinstance(t["renewals"], int) or t["renewals"] > max_renewals:
            problems.append(f"{where}: renewals {t['renewals']} over the cap of {max_renewals}")
        if not fn_in_module(t["id"], os.path.join(src, "src")):
            problems.append(f"{where}: no `fn {t['id'].rsplit('::', 1)[-1]}` in the backend/src "
                            "file its module path names; only lib tests can be quarantined")
    return problems, warnings


def filterset(test_ids, include):
    if not test_ids:
        return "none()" if include else "all()"
    union = " | ".join(f"test(={i})" for i in sorted(test_ids))
    return union if include else f"not ({union})"


def wc(value):
    """A value as workflow-command text: % CR LF encoded the way @actions/core
    does, so a field cannot end the annotation and start a command of its own."""
    return str(value).replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def md(value):
    """A value as one markdown table cell: no newline, no `|`, no backtick."""
    return re.sub(r"[\r\n|`]", " ", str(value))


def report(path, base):
    """Annotate every entry this change adds or extends relative to `base`, so a
    quarantine shows on the pull request, not only in the TOML diff."""
    root = os.path.dirname(os.path.dirname(os.path.abspath(path)))

    def git(*args):
        return subprocess.run(["git", "-C", root, *args], capture_output=True, text=True,
                              check=True).stdout

    doc = load(path)
    try:
        git("rev-parse", "--verify", "--quiet", f"{base}^{{commit}}")
    except subprocess.CalledProcessError:
        print(f"::warning title=Test quarantine changes not checked::no commit {base}")
        return 0
    try:
        old = tomllib.loads(git("show", f"{base}:.config/quarantine.toml"))
    except (subprocess.CalledProcessError, tomllib.TOMLDecodeError):
        old = {}
    before = {t.get("id"): t for t in old.get("test", [])}
    rows = []
    for t in doc.get("test", []):
        b = before.get(t.get("id"))
        if b is None:
            rows.append((t, "quarantined"))
        elif (str(t.get("expires")) > str(b.get("expires"))
              or str(t.get("renewals")) != str(b.get("renewals"))):
            rows.append((t, f"extended from {b.get('expires')}"))
    if not rows:
        print("quarantine: this change adds or extends no entry")
        return 0
    for t, what in rows:
        print(f"::warning file=.config/quarantine.toml,title=Test quarantine::{wc(t.get('id'))} "
              f"{wc(what)}: issue #{wc(t.get('issue'))}, added {wc(t.get('added'))}, expires "
              f"{wc(t.get('expires'))}, renewals {wc(t.get('renewals'))}")
    code = [f for f in git("diff", "--name-only", base, "--", "backend/src").splitlines() if f]
    if code:
        print(f"::warning file=.config/quarantine.toml,title=Test quarantine with a code change::"
              f"this change also edits {len(code)} file(s) under backend/src; a quarantine "
              f"next to a code change can hide a test the change broke")
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as fh:
            fh.write("### Test quarantine changes\n\n| test | change | issue | added | expires |\n"
                     "|---|---|---|---|---|\n")
            for t, what in rows:
                fh.write(f"| `{md(t.get('id'))}` | {md(what)} | #{md(t.get('issue'))} "
                         f"| {md(t.get('added'))} | {md(t.get('expires'))} |\n")
            if code:
                fh.write(f"\nAlso edits {len(code)} file(s) under backend/src.\n")
    return 0


def main(argv):
    path = os.environ.get("AK_QUARANTINE_FILE", os.path.join(REPO, ".config", "quarantine.toml"))
    if len(argv) == 4 and argv[1] == "report" and argv[2] == "--base":
        return report(path, argv[3])
    if len(argv) != 2 or argv[1] not in ("check", "exclude", "include"):
        print(__doc__, file=sys.stderr)
        return 2
    doc = load(path)
    if argv[1] == "check":
        src = os.environ.get("AK_QUARANTINE_SRC", os.path.join(REPO, "backend"))
        problems, warnings = check(doc, src)
        for w in warnings:
            print(f"::warning file=.config/quarantine.toml,title=Test quarantine::{w}")
        for p in problems:
            print(f"::error file=.config/quarantine.toml,title=Test quarantine::{p}")
        if problems:
            return 1
        print(f"quarantine: OK -- {len(doc.get('test', []))} quarantined test(s)")
        return 0
    print(filterset(live_ids(doc), argv[1] == "include"))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))

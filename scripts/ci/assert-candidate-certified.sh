#!/usr/bin/env bash
#
# Release gate: prove that a commit's images passed the full Release Gate
# BEFORE anything gives them a permanent name (issues #3771, #3772).
#
# WHY THIS EXISTS
#   Until now the immutable git tag was the trigger for testing. Everything
#   downstream of the tag push is irreversible -- the tag (ruleset 19144026),
#   `:X.Y.Z`, and for a while `:latest` -- so a gate failure burned a version
#   number. 1.9.0 hit every edge of that at once (#3769). The candidate flow
#   turns it around: release-candidate.yml gates a COMMIT, using the
#   `sha-<sha>` images Docker Publish already built for it, and on green
#   records a certification. This script is how every later step -- the
#   promote, docker-publish.yml's certified-candidate promote, and the run of
#   release.yml the promote dispatches on the tag -- checks that the
#   certification exists for the commit in front of it and still describes
#   what the registry serves. (A stable tag PUSH is refused outright by both
#   workflows before this script runs: the promote creates every stable tag,
#   and a ref created by GITHUB_TOKEN fires no push event.)
#
# THE CARRIER
#   The certification is a signed attestation (actions/attest, Sigstore via
#   GitHub OIDC) whose SUBJECT is each image's manifest-list digest and whose
#   predicate names the commit, the version, the gate run and every digest.
#   It is verified with `gh attestation verify`, pinned to the EXACT signing
#   identity that is allowed to certify: `--cert-identity
#   https://github.com/<repo>/.github/workflows/release-candidate.yml@refs/heads/main`,
#   the certificate's SubjectAlternativeName, compared byte-for-byte (a
#   `!=` in sigstore-go). Neither of gh's looser pins is enough on its own:
#   `--signer-workflow` builds a SAN regex with no `@ref`, so a copy of
#   release-candidate.yml on a topic branch, gate edited out, would match;
#   `--source-ref` compares the ref extension case-insensitively
#   (strings.EqualFold), so a branch named `Main` would too, and git refs are
#   case-sensitive. `--source-ref refs/heads/main` is still passed as a
#   second, independent check on the ref extension. release-candidate.yml
#   also refuses to run off main, by a case-sensitive shell comparison.
#
#   THIS PIN DOES NOT WIDEN for maintenance releases. A patch release is cut
#   from `release/X.Y.x`, but the candidate is still DISPATCHED ON MAIN and
#   certifies the branch's commit from there, so the only identity that can
#   ever produce an accepted certification remains main's copy of
#   release-candidate.yml. Which commits main may certify is a separate,
#   independent control: scripts/ci/resolve-certified-ref.sh derives the line
#   a commit belongs to from repository state (main, else the
#   `release/<X>.<Y>.x` its own Cargo.toml names). The predicate's `certified_ref` is checked against that derivation
#   below: it says which line the certified commit came from, and a
#   certification whose line disagrees with the repository is not promoted.
#   Nothing that can write an artifact or a commit status can forge it:
#   producing one needs the OIDC identity of release-candidate.yml, on
#   main, in this repository. A workflow artifact and a commit status are
#   written alongside it for humans; they are not what this script trusts.
#
# THE RULE, in one sentence:
#   for every image the release ships, the `sha-<sha>` tag must resolve NOW to
#   a digest that carries a valid certification from release-candidate.yml
#   whose predicate names THIS commit and these SAME digests.
#
#   ONE EXCEPTION, the scanner adapter (#4076). It is versioned by
#   docker/scanner-adapter/VERSION, and when that version was already published
#   from an earlier commit with unchanged sources, its exact tag STAYS on the
#   published digest: what the release ships is `:<adapter VERSION>`, not this
#   commit's `sha-<sha>` rebuild. The candidate then certifies the published
#   digest and records the decision in the predicate
#   (`scanner_adapter_decision: {decision: "stays", owner_rev, tag}`). For such
#   a certification the adapter's anchor is that tag instead of `sha-<sha>`:
#   it must resolve NOW to the certified digest, the tag must be the
#   predicate's own `scanner_adapter_version`, and the digest must carry the
#   same run's certification for THIS commit. The anchors to try are read from
#   the certifications on the FIRST image (the backend), which is always
#   anchored at `sha-<sha>`. A predicate with no decision, or "new", is
#   anchored at `sha-<sha>` exactly as before. The adapter's emitted digest is
#   the anchored one -- the digest that ships.
#
#   THE BACKEND'S -scanner VARIANT (#5971) lives in the backend repository
#   under `sha-<sha>-scanner`. It is certified by the same run when the commit
#   publishes it: the predicate names it as `digests.backend_scanner`. The
#   registry and the predicate must agree on whether it exists, so a variant
#   cannot ship ungated and a certification cannot name one that is gone.
#
#   Each clause is load-bearing:
#     * "resolve now" -- the registry is read at verification time, so an
#       image re-pushed under the same sha tag since certification is refused
#       (its digest has no attestation), and a sha tag that no longer exists
#       is a refusal, never a pass.
#     * "names this commit" -- an attestation is keyed by digest, and the same
#       bytes could in principle be tagged for another commit; the predicate
#       binds the digest set to one commit and the check reads it back.
#     * "these same digests" -- all three images must be named by ONE
#       certification (same candidate run), so a backend certified in one
#       run cannot be paired with an adapter from another. A digest can
#       carry more than one certification (the same commit certified twice
#       is allowed), so the run is chosen by content, deterministically:
#       the highest candidate run id that certified EVERY image for this
#       commit -- never "the first one gh happened to return".
#
# Exit codes (mirrors assert-preflight-evidence.sh):
#   0  certified; the digests and run ids are printed as key=value lines and
#      appended to $GITHUB_OUTPUT when set (backend_scanner_digest is empty
#      when the commit has no -scanner variant; with the scanner adapter:
#      scanner_adapter_decision = new|stays|<empty for a legacy predicate>,
#      scanner_adapter_owner_rev)
#   1  BLOCKED -- no certification for this commit, or it no longer matches
#   2  INFRA   -- could not measure (registry / attestations API). NOT a pass.
#
# Env:
#   CERT_SHA             (required) 40-hex commit
#   CERT_REPO            owner/name (default artifact-keeper/artifact-keeper)
#   CERT_WORKFLOW        path of the certifying workflow within the repo
#                        (default .github/workflows/release-candidate.yml)
#   CERT_SOURCE_REF      the ref that workflow must have run on
#                        (default refs/heads/main)
#   CERT_PREDICATE_TYPE  the predicate type the candidate attests
#   CERT_EXPECT_VERSION  optional: the predicate's version must equal this
#   CERT_IMAGES          space-separated `<key>=<registry/repository>` pairs
#                        (default: backend, openscap, scanner_adapter on ghcr)
#   CERT_DIGEST_CMD      digest probe (default .github/scripts/registry-tag-digest.sh)
#   CERT_RESOLVE_CMD     line resolver (default scripts/ci/resolve-certified-ref.sh)
#   GHCR_TOKEN, GH_TOKEN for the probe and for gh
#
set -uo pipefail

SHA="${CERT_SHA:-}"
REPO="${CERT_REPO:-artifact-keeper/artifact-keeper}"
WORKFLOW="${CERT_WORKFLOW:-.github/workflows/release-candidate.yml}"
SOURCE_REF="${CERT_SOURCE_REF:-refs/heads/main}"
PREDICATE_TYPE="${CERT_PREDICATE_TYPE:-https://github.com/artifact-keeper/artifact-keeper/attestations/release-candidate/v1}"
EXPECT_VERSION="${CERT_EXPECT_VERSION:-}"
IMAGES="${CERT_IMAGES:-backend=ghcr.io/${REPO}-backend openscap=ghcr.io/${REPO}-openscap scanner_adapter=ghcr.io/${REPO}-scanner-adapter}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
DIGEST_CMD="${CERT_DIGEST_CMD:-${ROOT}/.github/scripts/registry-tag-digest.sh}"
RESOLVE_CMD="${CERT_RESOLVE_CMD:-${ROOT}/scripts/ci/resolve-certified-ref.sh}"

RED=$'\033[31m'; GRN=$'\033[32m'; YEL=$'\033[33m'; RST=$'\033[0m'
[[ -t 1 ]] || { RED=""; GRN=""; YEL=""; RST=""; }

blocked() { printf '%sBLOCKED%s: %s\n' "$RED" "$RST" "$1"; echo "::error title=No release-candidate certification for this commit::$1"; exit 1; }
infra()   { printf '%sINFRA%s: %s\n'   "$YEL" "$RST" "$1"; echo "::error title=Certification could not be measured::$1 Retry; do not interpret as a pass."; exit 2; }

if [[ ! "$SHA" =~ ^[0-9a-f]{40}$ ]]; then
  infra "CERT_SHA must be a full 40-character commit sha (got '${SHA}')."
fi
command -v gh >/dev/null 2>&1 || infra "gh is not on PATH; the attestation cannot be verified."
command -v jq >/dev/null 2>&1 || infra "jq is not on PATH."
[[ -x "$DIGEST_CMD" ]] || infra "digest probe ${DIGEST_CMD} is not executable."
[[ -x "$RESOLVE_CMD" ]] || infra "line resolver ${RESOLVE_CMD} is not executable."

SHORT="${SHA:0:7}"
SIGNER="${REPO}/${WORKFLOW}"
IDENTITY="https://github.com/${SIGNER}@${SOURCE_REF}"

echo "== release-candidate certification gate =="
echo "repo:      $REPO"
echo "commit:    $SHA"
echo "sha tag:   sha-${SHORT}"
echo "identity:  $IDENTITY"
echo "ref:       $SOURCE_REF"
echo "predicate: $PREDICATE_TYPE"
echo

# Errors that mean "could not reach", as opposed to "looked and it is not
# there". Same vocabulary verify-release-assets.sh uses.
looks_like_infra() {
  grep -qiE 'timeout|timed out|connection refused|dial tcp|i/o timeout|temporarily unavailable|EOF|5[0-9][0-9] |rate limit|no such host|TLS handshake|network is unreachable' <<<"$1"
}

declare -A digest_of=()
declare -A predicate_of=()
declare -A candidates_of=()   # per image: JSON array of predicates naming THIS commit
keys=()

# ---------------------------------------------------------------------------
# 1. what the registry serves for sha-<sha>, per image
# ---------------------------------------------------------------------------
for pair in $IMAGES; do
  key="${pair%%=*}"; ref="${pair#*=}"
  registry="${ref%%/*}"; repository="${ref#*/}"
  keys+=("$key")
  answer="$("$DIGEST_CMD" "$registry" "$repository" "sha-${SHORT}" 2>/dev/null)" || true
  case "$answer" in
    sha256:*)
      digest_of["$key"]="$answer"
      echo "  ${key}: ${ref}:sha-${SHORT} -> ${answer}"
      ;;
    absent)
      blocked "${ref}:sha-${SHORT} does not exist. Docker Publish never built images for ${SHA} (a docs-only commit gets no build, #3629), or they were deleted. Certify a commit that has a green Docker Publish run."
      ;;
    *)
      infra "could not read ${ref}:sha-${SHORT} from the registry (probe said '${answer:-<no answer>}')."
      ;;
  esac
done
echo

# ---------------------------------------------------------------------------
# 2. a certification from the candidate workflow, on each of those digests
# ---------------------------------------------------------------------------
ADAPTER_KEY=scanner_adapter
declare -A anchor_digest=()   # "<key>|<tag>" -> digest the registry serves now

# certs_for <key> <ref> <digest> <where> <hard|soft>
# Sets CERTS to the JSON array of predicates on <digest> that name THIS commit.
# hard: no certification, or none for this commit, is a refusal (the rule).
# soft: either is an empty answer, for the adapter's alternative anchors; an
#       unreachable API is still INFRA, never an empty answer.
certs_for() {
  local key="$1" ref="$2" digest="$3" where="$4" mode="$5" subject out rc predicates mine other
  subject="oci://${ref}@${digest}"
  out=""; rc=0
  out="$(gh attestation verify "$subject" \
          --repo "$REPO" \
          --cert-identity "$IDENTITY" \
          --source-ref "$SOURCE_REF" \
          --predicate-type "$PREDICATE_TYPE" \
          --format json 2>&1)" || rc=$?
  if [[ "$rc" -ne 0 ]]; then
    if looks_like_infra "$out"; then
      printf '%s\n' "$out" | sed 's/^/      /'
      infra "gh attestation verify could not reach the attestations API or the registry for ${subject}."
    fi
    if [[ "$mode" == soft ]]; then
      echo "  ${key}: ${ref}@${digest} (${where}) carries no release-candidate certification"
      CERTS='[]'; return 0
    fi
    printf '%s\n' "$out" | sed 's/^/      /'
    blocked "${ref}@${digest} (${where}) carries no release-candidate certification signed by ${IDENTITY}. The full Release Gate has not passed on this commit's images. Dispatch the 'Release Candidate' workflow on ${SHA}, get it green, then retry."
  fi
  # Statements are found by shape rather than by position, so a change in
  # gh's JSON envelope does not silently turn every predicate into "missing".
  # ALL of them are kept: a digest certified twice carries two.
  predicates="$(jq -c '[.. | objects | select(has("predicateType") and has("predicate")) | .predicate | select(. != null)]' <<<"$out" 2>/dev/null || true)"
  [[ -n "$predicates" && "$(jq 'length' <<<"$predicates")" -gt 0 ]] || infra "gh attestation verify succeeded for ${subject} but its JSON carried no in-toto statement to read the predicate from."
  mine="$(jq -c --arg sha "$SHA" '[.[] | select(.commit_sha == $sha)]' <<<"$predicates")"
  if [[ "$(jq 'length' <<<"$mine")" -eq 0 ]]; then
    if [[ "$mode" == soft ]]; then
      echo "  ${key}: ${ref}@${digest} (${where}) is certified, but not for ${SHA}"
      CERTS='[]'; return 0
    fi
    other="$(jq -r 'first | .commit_sha // empty' <<<"$predicates")"
    blocked "the certification on ${key}'s digest names commit '${other:-<none>}', not ${SHA}. These bytes were certified for a different commit."
  fi
  CERTS="$mine"
}

for key in "${keys[@]}"; do
  for pair in $IMAGES; do [[ "${pair%%=*}" == "$key" ]] && ref="${pair#*=}"; done
  stays_tags=""
  if [[ "$key" == "$ADAPTER_KEY" && "$key" != "${keys[0]}" ]]; then
    # The adapter tags this commit's certifications on the first image say
    # the adapter ships at (#4076). None: the plain sha-<sha> rule applies.
    stays_tags="$(jq -r '[.[] | select((.scanner_adapter_decision.decision // "") == "stays")
                          | .scanner_adapter_decision.tag // "" | tostring] | unique | .[]' \
                    <<<"${candidates_of[${keys[0]}]}")"
  fi
  if [[ -z "$stays_tags" ]]; then
    certs_for "$key" "$ref" "${digest_of[$key]}" "sha-${SHORT}" hard
    candidates_of["$key"]="$CERTS"
  else
    registry="${ref%%/*}"; repository="${ref#*/}"
    certs_for "$key" "$ref" "${digest_of[$key]}" "sha-${SHORT}" soft
    all="$CERTS"
    while IFS= read -r tag; do
      # An exact X.Y.Z version only: the adapter's floating tags (`1`, `1.3`,
      # `latest`) move, so they can never be the anchor of a certification.
      [[ "$tag" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] \
        || blocked "a certification for ${SHA} anchors ${key} at the tag '${tag}', which is not an exact X.Y.Z adapter version."
      answer="$("$DIGEST_CMD" "$registry" "$repository" "$tag" 2>/dev/null)" || true
      case "$answer" in
        sha256:*)
          anchor_digest["${key}|${tag}"]="$answer"
          echo "  ${key}: ${ref}:${tag} -> ${answer} (the exact tag a certification says ships)"
          certs_for "$key" "$ref" "$answer" ":${tag}" soft
          all="$(jq -c -n --argjson a "$all" --argjson b "$CERTS" '$a + $b')"
          ;;
        absent)
          echo "  ${key}: ${ref}:${tag} does not exist"
          ;;
        *)
          infra "could not read ${ref}:${tag} from the registry (probe said '${answer:-<no answer>}')."
          ;;
      esac
    done <<<"$stays_tags"
    if [[ "$(jq 'length' <<<"$all")" -eq 0 ]]; then
      blocked "${key} carries no release-candidate certification for ${SHA}, neither on sha-${SHORT} nor on the published exact tag(s) the certification names ($(tr '\n' ' ' <<<"$stays_tags" | sed 's/ $//')). Dispatch the 'Release Candidate' workflow on ${SHA}, get it green, then retry."
    fi
    candidates_of["$key"]="$all"
  fi
  echo "  ${key}: certification verified (${IDENTITY}; $(jq 'length' <<<"${candidates_of[$key]}") statement(s) for this commit)"
done
echo

# ---------------------------------------------------------------------------
# 3. ONE candidate run must have certified every image for this commit. The
#    same commit may have been certified more than once (a re-dispatch after
#    an infra failure is allowed and leaves a second attestation per digest),
#    so the run is selected by content: the highest run id among those that
#    appear on ALL images. gh's ordering of statements plays no part.
# ---------------------------------------------------------------------------
for key in "${keys[@]}"; do
  if [[ "$(jq '[.[] | select((.candidate_run_id // "") != "")] | length' <<<"${candidates_of[$key]}")" -eq 0 ]]; then
    blocked "the certification on ${key}'s digest names no candidate run id; refusing to trust a predicate with no provenance of its own."
  fi
done
run_sets="$(for key in "${keys[@]}"; do printf '%s\n' "${candidates_of[$key]}"; done \
  | jq -s '[.[] | [.[] | .candidate_run_id // empty | tostring] | unique]')"
cert_run="$(jq -r '
  reduce .[1:][] as $s (.[0]; [.[] | select(. as $r | $s | index($r))])
  | sort_by(tonumber? // 0) | last // empty' <<<"$run_sets")"
if [[ -z "$cert_run" ]]; then
  per_image="$(for key in "${keys[@]}"; do printf '%s=%s ' "$key" "$(jq -r '[.[] | .candidate_run_id // "<none>"] | join("/")' <<<"${candidates_of[$key]}")"; done)"
  blocked "no single candidate run certified every image for ${SHA} (runs per image: ${per_image% }); an image set is certified by ONE run or not at all."
fi
for key in "${keys[@]}"; do
  predicate_of["$key"]="$(jq -c --arg r "$cert_run" '[.[] | select((.candidate_run_id | tostring) == $r)] | first' <<<"${candidates_of[$key]}")"
done

# ---------------------------------------------------------------------------
# 4. the selected predicate must be about THESE digests (and this version)
# ---------------------------------------------------------------------------
first_key="${keys[0]}"
p0="${predicate_of[$first_key]}"
cert_version="$(jq -r '.version // empty' <<<"$p0")"
gate_run="$(jq -r '.gate_run_id // empty' <<<"$p0")"

[[ -n "$gate_run" ]] || blocked "the certification names no Release Gate run id."
if [[ -n "$EXPECT_VERSION" && "$cert_version" != "$EXPECT_VERSION" ]]; then
  blocked "the certification is for version '${cert_version:-<none>}', but this release is ${EXPECT_VERSION}. Cargo.toml at ${SHA} must name the version being released; certify again."
fi

# WHICH LINE the commit belongs to -- main, or the `release/X.Y.x` its own
# Cargo.toml names -- derived from repository state, never from a caller.
# This is the second, independent control: the
# identity pin above says only main's workflow may certify; this says which
# commits it may certify. GITHUB_OUTPUT is withheld from the child so its keys
# do not land in this job's outputs alongside the gate's own.
rc=0
resolved="$(GITHUB_OUTPUT='' "$RESOLVE_CMD" "$SHA")" || rc=$?
case "$rc" in
  0) ;;
  1) blocked "${SHA} is on no line that may be released (see the resolver's message above)." ;;
  *) infra "could not resolve which line ${SHA} belongs to (resolver exit ${rc})." ;;
esac
derived_ref="$(sed -n 's/^certified_ref=//p' <<<"$resolved" | head -1)"
[[ "$derived_ref" == refs/heads/* ]] || infra "the line resolver named '${derived_ref:-<none>}', which is not a branch ref."
derived_blob="$(sed -n 's/^workflow_blob=//p' <<<"$resolved" | head -1)"

# The predicate records the line the certifying run resolved at signing time.
# It must agree with the line the repository names now: the same question,
# asked twice, at two different moments. Absent is tolerated only for main,
# where certifications minted before maintenance-branch candidates carry no
# such field and the line could not have been anything else.
cert_ref="$(jq -r '.certified_ref // empty' <<<"$p0")"
if [[ -z "$cert_ref" ]]; then
  if [[ "$derived_ref" != "refs/heads/main" ]]; then
    blocked "the certification names no certified_ref, but ${SHA} belongs to ${derived_ref}. A maintenance-line certification must record the line it certified; re-certify the commit."
  fi
  echo "  line:      ${derived_ref} (this certification predates certified_ref)"
elif [[ "$cert_ref" != "$derived_ref" ]]; then
  # ONE disagreement is not a disagreement: a maintenance commit that has
  # since been forward-merged to main. The resolver answers `main` from then
  # on (main wins), while the predicate still records the line the commit was
  # certified on -- and it is signed, so it cannot have been rewritten. Both
  # statements are true of the same commit. Refusing it would permanently kill
  # the documented idempotent re-promote after a transient failure, which is
  # exactly when it is needed (adversarial review, finding 4).
  # The line named must be the one THIS version belongs to, not merely a
  # well-shaped release ref (r2, finding N6): `release/9.9.x` on a 1.9.0
  # predicate is not a forward-merge, it is a disagreement.
  expected_line="refs/heads/release/$(cut -d. -f1-2 <<<"${cert_version}").x"
  if [[ "$derived_ref" == "refs/heads/main" && "$cert_ref" == "$expected_line" ]]; then
    echo "  line:      ${cert_ref} at signing time; ${SHA} has since been forward-merged to main. Both are true of this commit; accepted."
  else
    blocked "the certification says it certified '${cert_ref}', but ${SHA} belongs to ${derived_ref}. The signer and the repository disagree about which line this commit is on; nothing is promoted on a disagreement."
  fi
else
  echo "  line:      ${derived_ref}"
fi

# The workflow blob the certification RECORDED: release-candidate.yml at this
# commit, as the candidate read it at signing time. (Until #6122 the candidate
# also demanded that it be main's copy; that copy never runs, so it no longer
# does.) Comparing against that record rather than against main's tip is
# deliberate: main moves, and re-deciding the question at every promote would
# strand an already-certified commit on an unrelated merge (r2, finding N1).
# Both sides of this comparison are fixed by the commit, so it cannot rot.
# Absent is tolerated only for a legacy main certification.
cert_blob="$(jq -r '.certified_workflow_blob // empty' <<<"$p0")"
if [[ -z "$cert_blob" ]]; then
  # A LEGACY certification carries NEITHER field -- both were added together.
  # So the tolerance requires both to be absent and the line to be main; a
  # certification that names a line but records no blob is not legacy, however
  # the line resolves now (r3, item 1). Without the `cert_ref` clause a
  # forward-merged maintenance certification would slip through this branch
  # too, which is wider than the case it was written for.
  if [[ -n "$cert_ref" || "$derived_ref" != "refs/heads/main" ]]; then
    blocked "the certification records no certified_workflow_blob (certified_ref='${cert_ref:-<none>}', line ${derived_ref}). Only a certification predating both fields, on main, is accepted without one; re-certify ${SHA} with the current release-candidate.yml."
  fi
  echo "  workflow:  ${derived_blob:0:12} (this certification predates certified_workflow_blob)"
elif [[ "$cert_blob" != "$derived_blob" ]]; then
  blocked "the certification was made with ${WORKFLOW} blob ${cert_blob:0:12}, but ${SHA} carries ${derived_blob:0:12}. The commit's own tree cannot change, so this means the certification does not describe this commit."
else
  echo "  workflow:  ${derived_blob:0:12} (as recorded at certification time)"
fi

adapter_decision=""; adapter_owner=""
for key in "${keys[@]}"; do
  p="${predicate_of[$key]}"
  named="$(jq -r --arg k "$key" '.digests[$k] // empty' <<<"$p")"
  where="sha-${SHORT}"
  if [[ "$key" == "$ADAPTER_KEY" ]]; then
    adapter_decision="$(jq -r '.scanner_adapter_decision.decision // empty' <<<"$p")"
    adapter_owner="$(jq -r '.scanner_adapter_decision.owner_rev // empty' <<<"$p")"
    # owner_rev reaches the promote's tag message and summary: a commit sha
    # on "stays", nothing otherwise, and never anything else.
    case "$adapter_decision" in
      stays) [[ "$adapter_owner" =~ ^[0-9a-f]{40}$ ]] \
               || blocked "the certification says ${key} stays but records owner_rev '${adapter_owner}', which is not a 40-character commit sha." ;;
      *)     [[ -z "$adapter_owner" ]] \
               || blocked "the certification records owner_rev '${adapter_owner}' for scanner-adapter decision '${adapter_decision:-<none>}'; only \"stays\" has an owner." ;;
    esac
    case "$adapter_decision" in
      ""|new) ;;
      stays)
        # The certified adapter is the published exact tag, not the rebuild
        # (#4076). It is only that if the tag is the adapter's own VERSION
        # and the registry still serves the certified digest under it.
        tag="$(jq -r '.scanner_adapter_decision.tag // empty' <<<"$p")"
        adapter_version="$(jq -r '.scanner_adapter_version // empty' <<<"$p")"
        if [[ -z "$tag" || "$tag" != "$adapter_version" ]]; then
          blocked "the certification says ${key} stays on ':${tag:-<none>}', which is not its scanner_adapter_version '${adapter_version:-<none>}'. Refusing an adapter anchored anywhere but its own exact version."
        fi
        if [[ "$key" == "${keys[0]}" || -z "${anchor_digest["${key}|${tag}"]:-}" ]]; then
          blocked "the certification says ${key} stays on ':${tag}', but that tag does not resolve now. The adapter the release would ship is gone; certify again."
        fi
        digest_of["$key"]="${anchor_digest["${key}|${tag}"]}"
        where=":${tag}"
        echo "  ${key}:   stays on :${tag} (published from ${adapter_owner:0:7}); the certified adapter is that digest, not this commit's rebuild"
        ;;
      *)
        blocked "the certification records an unknown scanner-adapter decision '${adapter_decision}'."
        ;;
    esac
  fi
  if [[ "$named" != "${digest_of[$key]}" ]]; then
    blocked "the certification names ${key} as '${named:-<none>}' but the registry now serves ${digest_of[$key]} for ${where}. The bytes changed since the gate ran; certify again."
  fi
done

# ---------------------------------------------------------------------------
# 5. the backend's -scanner variant, when this commit publishes one
# ---------------------------------------------------------------------------
SCANNER_KEY=backend_scanner
scanner_digest=""
backend_ref=""
for pair in $IMAGES; do [[ "${pair%%=*}" == backend ]] && backend_ref="${pair#*=}"; done
if [[ -n "$backend_ref" ]]; then
  scanner_tag="sha-${SHORT}-scanner"
  named="$(jq -r '.digests.backend_scanner // empty' <<<"${predicate_of[backend]}")"
  answer="$("$DIGEST_CMD" "${backend_ref%%/*}" "${backend_ref#*/}" "$scanner_tag" 2>/dev/null)" || true
  case "$answer" in
    sha256:*) echo "  ${SCANNER_KEY}: ${backend_ref}:${scanner_tag} -> ${answer}" ;;
    absent)   answer="" ;;
    *)        infra "could not read ${backend_ref}:${scanner_tag} from the registry (probe said '${answer:-<no answer>}')." ;;
  esac
  if [[ -z "$named" && -n "$answer" ]]; then
    blocked "${backend_ref}:${scanner_tag} exists, but the certification names no ${SCANNER_KEY} digest. The -scanner variant would ship without the gate; certify again."
  elif [[ -n "$named" && -z "$answer" ]]; then
    blocked "the certification names ${SCANNER_KEY} as ${named}, but ${backend_ref}:${scanner_tag} does not exist."
  elif [[ -n "$named" && "$named" != "$answer" ]]; then
    blocked "the certification names ${SCANNER_KEY} as '${named}' but the registry now serves ${answer} for ${scanner_tag}. The bytes changed since the gate ran; certify again."
  elif [[ -n "$named" ]]; then
    certs_for "$SCANNER_KEY" "$backend_ref" "$answer" "$scanner_tag" hard
    if ! jq -e --arg r "$cert_run" 'any(.[]; (.candidate_run_id // "" | tostring) == $r)' <<<"$CERTS" >/dev/null; then
      blocked "${SCANNER_KEY} at ${answer} carries no certification from candidate run ${cert_run}, the run that certified the other images for ${SHA}."
    fi
    scanner_digest="$answer"
    echo "  ${SCANNER_KEY}: certification verified (candidate run ${cert_run})"
  fi
fi

printf '%sCERTIFIED%s: %s at %s passed the Release Gate (candidate run %s, gate run %s).\n' \
  "$GRN" "$RST" "${cert_version:-<unversioned>}" "$SHA" "$cert_run" "$gate_run"

emit() {
  echo "$1=$2"
  [[ -n "${GITHUB_OUTPUT:-}" ]] && echo "$1=$2" >> "$GITHUB_OUTPUT"
  return 0
}
emit certified true
emit version "$cert_version"
emit candidate_run_id "$cert_run"
emit gate_run_id "$gate_run"
for key in "${keys[@]}"; do emit "${key}_digest" "${digest_of[$key]}"; done
[[ -z "$backend_ref" ]] || emit "${SCANNER_KEY}_digest" "$scanner_digest"
if [[ " ${keys[*]} " == *" ${ADAPTER_KEY} "* ]]; then
  emit "${ADAPTER_KEY}_decision" "$adapter_decision"
  emit "${ADAPTER_KEY}_owner_rev" "$adapter_owner"
fi

if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
  {
    echo "### Release-candidate certification: PASS"
    echo
    echo "| | |"
    echo "|---|---|"
    echo "| commit | \`${SHA}\` |"
    echo "| version | ${cert_version} |"
    echo "| candidate run | ${cert_run} |"
    echo "| gate run | ${gate_run} |"
    for key in "${keys[@]}"; do echo "| ${key} | \`${digest_of[$key]}\` |"; done
    [[ -z "$scanner_digest" ]] || echo "| ${SCANNER_KEY} | \`${scanner_digest}\` |"
    [[ -n "$adapter_decision" ]] && echo "| scanner-adapter decision | ${adapter_decision}${adapter_owner:+ (published from \`${adapter_owner:0:7}\`)} |"
  } >> "$GITHUB_STEP_SUMMARY"
fi
exit 0

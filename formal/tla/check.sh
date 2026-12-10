#!/usr/bin/env bash
# Model-check every TLA+ model in this directory and compare each result with
# the outcome its .cfg declares on its first line:
#   \* Expected: no error.                -> TLC must find no error
#   \* Expected: <Name> violated ...      -> TLC must report <Name> violated
# A model that was meant to fail (the code as built, a partial fix) is as
# much a result as one that passes, so both are checked.
#
# A config whose first line contains [deep] has bounds too large for every
# CI run (minutes, millions of states); it runs only with --deep.
#
# Needs Java 11+. Downloads the pinned tla2tools.jar once into .tools/.
# TLC_WORKERS (default auto) and TLC_JAVA_OPTS (e.g. -Xmx24g) tune a run;
# TMPDIR decides where TLC writes its state files.
set -euo pipefail
cd "$(dirname "$0")"

# v1.7.4 is immutable; v1.8.0 is a rolling release whose jar is replaced in place.
TLA_VERSION="1.7.4"
TLA_SHA256="936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88"
JAR=".tools/tla2tools-${TLA_VERSION}.jar"
if [[ ! -f "$JAR" ]]; then
  mkdir -p .tools
  # Download beside the final path and move it in only once its checksum
  # holds, so a bad download never sticks in .tools/.
  curl -fsSL -o "$JAR.part" \
    "https://github.com/tlaplus/tlaplus/releases/download/v${TLA_VERSION}/tla2tools.jar"
  echo "${TLA_SHA256}  ${JAR}.part" | shasum -a 256 -c - >/dev/null
  mv "$JAR.part" "$JAR"
fi
echo "${TLA_SHA256}  ${JAR}" | shasum -a 256 -c - >/dev/null

# The temporal properties a config checks: the names after PROPERTY or
# PROPERTIES, up to the next keyword.
properties() {
  awk '/^[A-Z]+([ \t]|$)/ { inprop = ($1 == "PROPERTY" || $1 == "PROPERTIES"); $1 = "" }
       inprop { for (i = 1; i <= NF; i++) if ($i != "") print $i }' "$1"
}

deep=0
[[ "${1:-}" == "--deep" ]] && deep=1

fail=0
for cfg in *.cfg; do
  if [[ $deep -eq 0 ]] && head -1 "$cfg" | grep -q '\[deep\]'; then
    printf 'skip  %-32s [deep]; run with --deep\n' "$cfg"
    continue
  fi
  spec="${cfg%%_*}.tla"
  expected="$(head -1 "$cfg")"
  meta="$(mktemp -d)"
  # shellcheck disable=SC2086  # TLC_JAVA_OPTS is a list of flags
  out="$(java -XX:+UseParallelGC ${TLC_JAVA_OPTS:-} -cp "$JAR" tlc2.TLC \
           -workers "${TLC_WORKERS:-auto}" -deadlock \
           -config "$cfg" -metadir "$meta" "$spec" 2>&1 || true)"
  rm -rf "$meta" ./*_TTrace_*
  states="$(grep -E 'distinct states found' <<<"$out" | tail -1 | sed -E 's/.*generated, ([0-9,]+) distinct.*/\1/')"
  if grep -q 'Expected: no error' <<<"$expected"; then
    if grep -q 'No error has been found' <<<"$out"; then
      printf 'ok    %-32s no error (%s states)\n' "$cfg" "$states"
    else
      printf 'FAIL  %-32s expected no error, got:\n' "$cfg"
      grep -E '^Error|violated' <<<"$out" | head -3 | sed 's/^/        /'
      fail=1
    fi
  else
    if ! want="$(sed -nE 's/.*Expected: ([A-Za-z]+) violated.*/\1/p' <<<"$expected")" || [[ -z "$want" ]]; then
      printf 'FAIL  %-32s first line names neither "no error" nor "<Name> violated"\n' "$cfg"
      fail=1
      continue
    fi
    # TLC names a violated invariant but not a violated temporal property
    # ("Temporal properties were violated"), so that message counts only when
    # <Name> is the one temporal property the config checks.
    named=0 temporal=0
    grep -Eq "(Invariant|Temporal property|Property) ${want} (is|was) violated" <<<"$out" && named=1
    if grep -q 'Temporal properties were violated' <<<"$out" \
       && [[ "$(properties "$cfg" | sort -u | tr '\n' ' ')" == "${want} " ]]; then
      temporal=1
    fi
    if [[ $named -eq 1 || $temporal -eq 1 ]]; then
      printf 'ok    %-32s %s violated, as expected\n' "$cfg" "$want"
    else
      printf 'FAIL  %-32s expected %s violated, got:\n' "$cfg" "$want"
      grep -E '^Error|violated|No error' <<<"$out" | head -3 | sed 's/^/        /'
      fail=1
    fi
  fi
done
exit "$fail"

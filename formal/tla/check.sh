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
  curl -fsSL -o "$JAR" \
    "https://github.com/tlaplus/tlaplus/releases/download/v${TLA_VERSION}/tla2tools.jar"
fi
echo "${TLA_SHA256}  ${JAR}" | shasum -a 256 -c - >/dev/null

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
    want="$(sed -E 's/.*Expected: ([A-Za-z]+) violated.*/\1/' <<<"$expected")"
    if grep -Eq "(Invariant|Temporal property|Property) ${want} (is|was) violated|Temporal properties were violated" <<<"$out"; then
      printf 'ok    %-32s %s violated, as expected\n' "$cfg" "$want"
    else
      printf 'FAIL  %-32s expected %s violated, got:\n' "$cfg" "$want"
      grep -E '^Error|violated|No error' <<<"$out" | head -3 | sed 's/^/        /'
      fail=1
    fi
  fi
done
exit "$fail"

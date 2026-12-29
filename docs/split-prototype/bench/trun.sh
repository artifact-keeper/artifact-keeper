#!/bin/bash
# run every lib and bin test of a layout against its own fresh database, same way for each
D=$WORK; cd $D; export PATH=$HOME/.local/bin:$HOME/.cargo/bin:$PATH
[ -n "$NOWAIT" ] || while systemctl --user is-active --quiet ak-tbench3; do sleep 15; done
NX=$(command -v cargo-nextest)
for v in "$@"; do DB=audit_split_$v; f=""; case $v in a) ;; *) f="--features artifact-keeper-backend/test-support";; esac
  docker exec ak-audit-pg psql -q -U registry -d postgres -c "DROP DATABASE IF EXISTS $DB WITH (FORCE)" -c "CREATE DATABASE $DB" >/dev/null
  export DATABASE_URL=postgresql://registry:registry@127.0.0.1:55440/$DB; sqlx migrate run --source a/backend/migrations > logs/mig-$v.log 2>&1 || { echo "$v migrate failed"; exit 1; }
  s=$(date +%s)
  docker run --rm --name ak-split-$v --network host --cpus 12 --memory 60g --memory-swap 60g -v $D/$v:/app:z -v $D/target/$v:/app/target:z -v $D/cargo-registry:/root/.cargo/registry:z -v $NX:/usr/local/bin/cargo-nextest:ro -w /app \
    -e DATABASE_URL=$DATABASE_URL -e AK_TESTS_REQUIRE_DB=1 -e JWT_SECRET=$JWT_SECRET -e SQLX_OFFLINE=true -e SQLX_OFFLINE_DIR=/app/.sqlx -e CARGO_INCREMENTAL=0 -e CARGO_BUILD_JOBS=12 -e CARGO_TERM_COLOR=never -e NEXTEST_COLOR=never \
    ak-cgu-deps:local cargo nextest run --workspace --lib --bins $f --test-threads 8 --no-fail-fast --status-level all --final-status-level fail --failure-output final > logs/trun-$v.log 2>&1
  echo "$v rc=$? $(( $(date +%s)-s ))s $(grep -a 'Summary \[' logs/trun-$v.log | tail -1)"
  sed -nE 's/^ +(PASS|FAIL|TIMEOUT|SIG[A-Z]+|ABORT|LEAK[^[]*) \[[^]]*\] +(\([^)]*\) +)?//p' logs/trun-$v.log >/dev/null
done

#!/bin/bash
# test builds on 4 cpus, own crates only (third-party cached)
cd $WORK; echo "rep,variant,wall_s,cpu_s,peak_anon_mb,rc" > tresults.csv
for r in 0 1 2; do for v in a c s; do
  f=""; [ $v = a ] || f="--features artifact-keeper-backend/test-support"
  docker run --rm -v $PWD/target/$v:/t:z ak-cgu-deps:local bash -c 'for d in deps .fingerprint build incremental; do find /t/debug/$d -maxdepth 1 \( -name "*artifact_keeper*" -o -name "*artifact-keeper*" -o -name "*ak-build-info*" -o -name "*ak_build_info*" \) -exec rm -rf {} + 2>/dev/null; done; true'
  s=$(date +%s); bash run.sh $v 4 80g bash -c "cargo test --workspace --lib --no-run $f; echo RC \$?; echo CPU \$(grep usage_usec /sys/fs/cgroup/cpu.stat | cut -d' ' -f2)" > logs/tb-$r-$v.log 2>&1 &
  p=$!; pk=0; while kill -0 $p 2>/dev/null; do id=$(docker inspect -f '{{.State.Pid}}' ak-split-$v 2>/dev/null); a=$(grep -w ^anon /sys/fs/cgroup$(cut -d: -f3 /proc/$id/cgroup 2>/dev/null)/memory.stat 2>/dev/null | cut -d' ' -f2); [ -n "$a" ] && [ "$a" -gt $pk ] && pk=$a; sleep 2; done
  echo "$r,$v,$(( $(date +%s)-s )),$(( $(grep ^CPU logs/tb-$r-$v.log | cut -d' ' -f2)/1000000 )),$((pk/1048576)),$(grep ^RC logs/tb-$r-$v.log)" | tee -a tresults.csv
  [ $r = 0 ] && [ $v = s ] && { bash run.sh s 4 80g cargo test --workspace --lib $f -- --list 2>/dev/null | grep ": test$" | sort -u > logs/tests-s.txt; echo "S tests $(wc -l < logs/tests-s.txt), differ from today: $(comm -3 logs/tests-s.txt <(sort -u logs/tests-a.txt) | wc -l)"; }
done; done

#!/bin/bash
# like ebench-x.sh, but with cargo's incremental builds switched on, as on a developer machine
D=$WORK; cd $D; export INC=1; O=eresults-inc.csv; echo "rep,edit,variant,wall_s,cpu_s,crates_rebuilt,rc,load" > $O; n=900
flags(){ [ $1 = a ] || echo "--features artifact-keeper-backend/test-support"; }
build(){ bash run.sh $1 4 80g bash -c "cargo test --workspace --lib --no-run $(flags $1); echo RC \$?; echo CPU \$(grep usage_usec /sys/fs/cgroup/cpu.stat | cut -d' ' -f2)"; }
for v in a p2x sx; do build $v > logs/i-base-$v.log 2>&1; echo "base $v $(grep ^RC logs/i-base-$v.log)"; done
for r in 1 2; do for v in $([ $r = 1 ] && echo p2x sx a || echo a sx p2x); do
  for e in none:- format:api/handlers/npm.rs service:services/lifecycle_service.rs proxy:services/proxy_service.rs core:error.rs; do k=${e%%:*}; f=${e#*:}
    if [ $k != none ]; then n=$((n+1)); t=$(find $v/backend -path "*src/$f" -printf '%s %p\n' | sort -rn | head -1 | cut -d' ' -f2); [ -f $t.poc-orig ] || cp -p $t $t.poc-orig
      printf '\n#[allow(dead_code)]\npub(crate) fn poc_touch_%s() -> u32 { %s }\n' $n $n >> $t; fi
    l=$(cut -d' ' -f1 /proc/loadavg); s=$(date +%s); build $v > logs/i-$r-$k-$v.log 2>&1
    echo "$r,$k,$v,$(( $(date +%s)-s )),$(( $(grep ^CPU logs/i-$r-$k-$v.log | cut -d' ' -f2)/1000000 )),$(grep -c Compiling logs/i-$r-$k-$v.log),$(grep ^RC logs/i-$r-$k-$v.log),$l" | tee -a $O
  done; done; done
find a/backend p2x/backend sx/backend -name '*.poc-orig' | while read o; do mv $o ${o%.poc-orig}; touch ${o%.poc-orig}; done; echo INC-DONE

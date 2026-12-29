#!/bin/bash
# change one file, time the rebuild of all tests on 4 cpus; third-party and untouched crates stay built
D=$WORK; cd $D; echo "rep,edit,variant,wall_s,cpu_s,crates_rebuilt,rc,load" > eresults.csv; n=0
flags(){ [ $1 = a ] || echo "--features artifact-keeper-backend/test-support"; }
build(){ bash run.sh $1 4 80g bash -c "cargo test --workspace --lib --no-run $(flags $1); echo RC \$?; echo CPU \$(grep usage_usec /sys/fs/cgroup/cpu.stat | cut -d' ' -f2)"; }
for r in 1 2; do for v in $([ $r = 1 ] && echo a p2 c s p p3 b || echo b p3 s p c p2 a); do
  build $v > logs/e-base-$r-$v.log 2>&1
  for e in none:- format:api/handlers/npm.rs service:services/lifecycle_service.rs proxy:services/proxy_service.rs core:error.rs; do k=${e%%:*}; f=${e#*:}
    if [ $k != none ]; then n=$((n+1)); t=$(find $v/backend -path "*src/$f" -printf '%s %p\n' | sort -rn | head -1 | cut -d' ' -f2); [ -f $t.poc-orig ] || cp -p $t $t.poc-orig
      printf '\n#[allow(dead_code)]\npub(crate) fn poc_touch_%s() -> u32 { %s }\n' $n $n >> $t; fi
    l=$(cut -d' ' -f1 /proc/loadavg); s=$(date +%s); build $v > logs/e-$r-$k-$v.log 2>&1
    echo "$r,$k,$v,$(( $(date +%s)-s )),$(( $(grep ^CPU logs/e-$r-$k-$v.log | cut -d' ' -f2)/1000000 )),$(grep -c Compiling logs/e-$r-$k-$v.log),$(grep ^RC logs/e-$r-$k-$v.log),$l" | tee -a eresults.csv
  done; done; done
find ?/backend p2/backend p3/backend -name '*.poc-orig' | while read o; do mv $o ${o%.poc-orig}; touch ${o%.poc-orig}; done

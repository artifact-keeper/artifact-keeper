#!/bin/bash
# replay the files of 20 real commits; time the rebuild of all tests on 4 cpus, own crates kept from the previous build
D=$WORK; cd $D; O=replay.csv; echo "n,commit,variant,wall_s,cpu_s,crates_rebuilt,rc,load" > $O
flags(){ [ $1 = a ] || echo "--features artifact-keeper-backend/test-support"; }
build(){ bash run.sh $1 4 80g bash -c "cargo test --workspace --lib --no-run $(flags $1); echo RC \$?; echo CPU \$(grep usage_usec /sys/fs/cgroup/cpu.stat | cut -d' ' -f2)"; }
for v in p2x sx a; do build $v > logs/r-base-$v.log 2>&1; echo "0,base,$v,,,$(grep -c Compiling logs/r-base-$v.log),$(grep ^RC logs/r-base-$v.log)," | tee -a $O; done
for i in $(seq 20); do
  vs="p2x sx"; [ $((i%2)) = 0 ] && vs="sx p2x"; [ $((i%4)) = 1 ] && vs="$vs a"
  for v in $vs; do set -- $(sed -n "${i}p" replay/$v.txt); shift; c=$1; shift
    for t in "$@"; do [ -f $v/$t ] || { echo "missing $v/$t"; continue; }; [ -f $v/$t.poc-orig ] || cp -p $v/$t $v/$t.poc-orig; printf '\n#[allow(dead_code)]\npub(crate) fn poc_replay_%s() -> u32 { %s }\n' $i $i >> $v/$t; done
    l=$(cut -d' ' -f1 /proc/loadavg); s=$(date +%s); build $v > logs/r-$i-$v.log 2>&1
    echo "$i,$c,$v,$(( $(date +%s)-s )),$(( $(grep ^CPU logs/r-$i-$v.log | cut -d' ' -f2)/1000000 )),$(grep -c Compiling logs/r-$i-$v.log),$(grep ^RC logs/r-$i-$v.log),$l" | tee -a $O
  done; done
find a/backend p2x/backend sx/backend -name '*.poc-orig' | while read o; do mv $o ${o%.poc-orig}; touch ${o%.poc-orig}; done; echo DONE

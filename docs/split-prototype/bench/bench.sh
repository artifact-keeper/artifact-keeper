#!/bin/bash
# bench.sh <label> <variant> <cpus> <mem> : rebuild all our own crates in release (third-party crates stay cached), record numbers
cd $WORK; L=$1; v=$2; c=$3; m=$4; T=target/$v; N=ak-split-$v
clean(){ docker run --rm -v $PWD/$T:/t ak-split-base:local bash -c 'cd /t; rm -rf release/artifact-keeper* release/cargo-timings; for d in deps .fingerprint build incremental; do find release/$d -maxdepth 1 \( -name "*artifact_keeper*" -o -name "*artifact-keeper*" -o -name "*ak-build-info*" -o -name "*ak_build_info*" -o -name "*mcp_introspector*" \) -exec rm -rf {} + 2>/dev/null; done'; }
for t in 1 2 3 4 5; do clean && ! ls -d $T/release/.fingerprint/*artifact_keeper* >/dev/null 2>&1 && break; sleep 20; done
ls -d $T/release/.fingerprint/*artifact_keeper* >/dev/null 2>&1 && { echo "$L,$v,CLEAN-FAILED" | tee -a bench-errors.txt; exit 1; }
load=$(cut -d' ' -f1 /proc/loadavg); s=$(date +%s)
bash run.sh $v $c $m bash -c 'export GIT_SHA=poc; cargo auditable build --release --features jemalloc --bin artifact-keeper --timings; rc=$?; echo RC $rc; echo CPUUSEC $(grep usage_usec /sys/fs/cgroup/cpu.stat | cut -d" " -f2); echo OOM $(grep -w oom_kill /sys/fs/cgroup/memory.events)' > logs/$L-$v.log 2>&1 &
p=$!; peak=0; big=0
while kill -0 $p 2>/dev/null; do
  id=$(docker inspect -f '{{.State.Pid}}' $N 2>/dev/null); 
  if [ -n "$id" ] && [ "$id" != 0 ]; then
    a=$(grep -w ^anon /sys/fs/cgroup$(cut -d: -f3 /proc/$id/cgroup 2>/dev/null)/memory.stat 2>/dev/null | cut -d' ' -f2); [ -n "$a" ] && [ "$a" -gt $peak ] && peak=$a
    r=$(ps -C rustc -o rss= | sort -n | tail -1); [ -n "$r" ] && [ "$r" -gt $big ] && big=$r
  fi; sleep 2; done
e=$(date +%s); b=$(stat -c %s $T/release/artifact-keeper 2>/dev/null)
mkdir -p timings; cp $T/cargo-timings/cargo-timing.html timings/$L-$v.html 2>/dev/null
fresh=$(grep -c "Compiling" logs/$L-$v.log)
echo "$L,$v,$c,$m,$((e-s)),$(( $(grep ^CPUUSEC logs/$L-$v.log | cut -d' ' -f2) / 1000000 )),$((peak/1048576)),$((big/1024)),$b,$fresh,$load,$(grep ^RC logs/$L-$v.log),$(grep ^OOM logs/$L-$v.log)" | tee -a results.csv

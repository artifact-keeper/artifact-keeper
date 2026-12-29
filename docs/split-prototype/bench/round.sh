#!/bin/bash
cd $WORK
[ -f results.csv ] || echo "label,variant,cpus,mem,wall_s,cpu_s,peak_anon_mb,largest_rustc_mb,binary,compiled,load_before,rc,oom" > results.csv
if [ ! -f deps.done ]; then
  # third-party crates once, in variant a, then copied
  bash bench.sh warm a 24 70g
  docker run --rm -v $PWD/target:/t ak-split-base:local bash -c 'for v in b c; do mkdir -p /t/$v; rm -rf /t/$v/release; cp -a /t/a/release /t/$v/; done'
  for v in b c; do bash bench.sh warm $v 24 70g; done
  touch deps.done
fi
for r in "$@"; do for v in a b c; do bash bench.sh gh4-$r $v 4 60g; done; done

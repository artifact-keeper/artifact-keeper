#!/bin/bash
# same load on each program in turn: server 4 cpus, database 4, client 4; 3 rounds, rotating order
cd $WORK; while [ $(grep -c "^lim16" results.csv) -lt 3 ]; do sleep 5; done; sleep 60; cp bin/a bin/a2; [ -x bin/oha ] || { curl -fsSL -o bin/oha https://github.com/hatoo/oha/releases/download/v1.17.0/oha-linux-amd64; echo "85c6eb98066b8c8bd513b2dd96fafd8f9863249ea653606bae1ca2e3a75c43d2  bin/oha" | sha256sum -c || exit 1; chmod +x bin/oha; }
docker update --cpuset-cpus 4-7 ak-split-pg >/dev/null; echo "round,variant,case,rps,p50_ms,p99_ms,non2xx,rss_mb" > speed2.csv; P=18290
round(){ r=$1; shift; for v in "$@"; do docker rm -f ak-split-run-$v ak-split-spd >/dev/null 2>&1
  docker run -d --name ak-split-spd --cpuset-cpus 0-3 --network ak-split-net -p 127.0.0.1:$P:8080 -v $PWD/bin/$v:/ak:ro -e DATABASE_URL=postgresql://registry:registry@ak-split-pg:5432/ak_a -e JWT_SECRET=$JWT_SECRET -e ADMIN_PASSWORD='PocOnly-Admin-12345' -e ENABLE_SWAGGER=true -e STORAGE_BACKEND=filesystem -e STORAGE_PATH=/tmp/art -e BIND_ADDRESS=0.0.0.0:8080 -e RUST_LOG=error -e RATE_LIMIT_ENABLED=false --tmpfs /tmp ak-split-base:local /ak >/dev/null
  for i in $(seq 1 100); do curl -fs -o /dev/null http://127.0.0.1:$P/health && break; sleep 0.5; done
  tok=$(curl -s -XPOST -H 'content-type: application/json' -d '{"username":"admin","password":"PocOnly-Admin-12345"}' http://127.0.0.1:$P/api/v1/auth/login | python3 -c 'import json,sys;print(json.load(sys.stdin)["access_token"])')
  head -c 65536 /dev/zero > /tmp/ak-b.bin; curl -s -o /dev/null -XDELETE -H "Authorization: Bearer $tok" http://127.0.0.1:$P/api/v1/repositories/spd; curl -s -o /dev/null -XPOST -H "Authorization: Bearer $tok" -H 'content-type: application/json' -d '{"key":"spd","name":"spd","format":"generic","repo_type":"local"}' http://127.0.0.1:$P/api/v1/repositories
  curl -s -o /dev/null -w "$v put %{http_code}\n" -T /tmp/ak-b.bin -H "Authorization: Bearer $tok" -H 'content-type: application/octet-stream' http://127.0.0.1:$P/api/v1/repositories/spd/artifacts/x/1.0/s.bin
  t(){ c=$1; u=$2; shift 2; taskset -c 8-11 bin/oha --no-tui --output-format json -c 32 -z ${Z:-10s} "$@" http://127.0.0.1:$P$u > /tmp/ak-o.json 2>/dev/null; python3 - "$r,$v,$c" $(docker top ak-split-spd -o pid,rss | tail -1 | awk "{print \$2}") <<'P' | tee -a speed2.csv
import json,sys
d=json.load(open('/tmp/ak-o.json')); s=d['summary']; l=d['latencyPercentiles']; bad=sum(n for k,n in d['statusCodeDistribution'].items() if k[0]!='2')
print(f"{sys.argv[1]},{s['requestsPerSec']:.0f},{l['p50']*1e3:.2f},{l['p99']*1e3:.2f},{bad},{int(sys.argv[2])//1024}")
P
  }
  Z=5s t warm /api/v1/repositories/spd/download/x/1.0/s.bin -H "Authorization: Bearer $tok"
  t download /api/v1/repositories/spd/download/x/1.0/s.bin -H "Authorization: Bearer $tok"
  t npm /npm/r-npm/x -H "Authorization: Bearer $tok"
  t repolist /api/v1/repositories -H "Authorization: Bearer $tok"
  t listing /api/v1/repositories/r-npm/artifacts -H "Authorization: Bearer $tok"
done; }
O=(a p2x sx a2)
for r in $(seq 1 10); do k=$((r%4)); round $r ${O[$k]} ${O[$(((k+1)%4))]} ${O[$(((k+2)%4))]} ${O[$(((k+3)%4))]}; done
docker rm -f ak-split-spd >/dev/null

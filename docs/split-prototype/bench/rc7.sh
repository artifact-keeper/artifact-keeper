#!/bin/bash
# cached files of a remote repository, with the database in memory so disk waits do not hide the program
cd $WORK; [ -n "$NOWAIT" ] || while pgrep -f "^bash ychain3.sh" >/dev/null; do sleep 10; done
P=18291; V=(a p2y a2 sy p2); O=rc7.csv; echo "round,variant,cpu_us_per_req,rps,p50_ms,p99_ms,steady_p50_ms,steady_p99_ms,bad" > $O
docker rm -f ak-split-pgm ak-split-up ak-split-rc >/dev/null 2>&1
docker run -d --name ak-split-pgm --cpuset-cpus 4-7 --network ak-split-net --tmpfs /var/lib/postgresql:size=4g -e POSTGRES_USER=registry -e POSTGRES_PASSWORD=registry -e POSTGRES_DB=ak postgres:18-alpine -c fsync=off -c synchronous_commit=off -c max_connections=200 >/dev/null
docker run -d --name ak-split-up --cpuset-cpus 12-13 --network ak-split-net -v $PWD/up:/usr/share/nginx/html:ro nginx:alpine >/dev/null; sleep 12
for r in $(seq 1 ${ROUNDS:-20}); do for j in 0 1 2 3 4; do v=${V[$(((r+j*(r%4+1))%5))]}; docker rm -f ak-split-rc >/dev/null 2>&1
  docker run -d --name ak-split-rc --cpuset-cpus 0-3 --network ak-split-net -p 127.0.0.1:$P:8080 -v $PWD/bin/$v:/ak:ro -e DATABASE_URL=postgresql://registry:registry@ak-split-pgm:5432/ak -e JWT_SECRET=$JWT_SECRET -e ADMIN_PASSWORD='PocOnly-Admin-12345' -e STORAGE_BACKEND=filesystem -e STORAGE_PATH=/tmp/art -e BIND_ADDRESS=0.0.0.0:8080 -e RUST_LOG=error -e UPSTREAM_ALLOW_PRIVATE_IPS=true -e RATE_LIMIT_ENABLED=false --tmpfs /tmp ak-split-base:local /ak >/dev/null
  for i in $(seq 1 200); do curl -fs -o /dev/null http://127.0.0.1:$P/health && break; sleep 0.5; done
  tok=$(curl -s -XPOST -H 'content-type: application/json' -d '{"username":"admin","password":"PocOnly-Admin-12345"}' http://127.0.0.1:$P/api/v1/auth/login | python3 -c 'import json,sys;print(json.load(sys.stdin)["access_token"])')
  H="Authorization: Bearer $tok"; B=http://127.0.0.1:$P; K=rc$r$v
  curl -s -o /dev/null -w "%{http_code} " -XPOST -H "$H" -H 'content-type: application/json' -d "{\"key\":\"$K\",\"name\":\"$K\",\"format\":\"generic\",\"repo_type\":\"remote\",\"upstream_url\":\"http://ak-split-up\"}" $B/api/v1/repositories
  U=$B/api/v1/repositories/$K/download/7.bin; curl -s -o /dev/null -w "%{http_code} %{size_download}\n" -H "$H" $U
  cg=/sys/fs/cgroup$(cut -d: -f3 /proc/$(docker inspect -f '{{.State.Pid}}' ak-split-rc)/cgroup)/cpu.stat; u(){ awk '/^usage_usec/{print $2}' $cg; }
  taskset -c 8-11 bin/oha --no-tui -c 8 -n 2000 -H "$H" $U >/dev/null 2>&1
  x=$(u); taskset -c 8-11 bin/oha --no-tui --output-format json -c 8 -n 8000 -H "$H" $U > /tmp/ak-r1.json 2>/dev/null; y=$(u)
  taskset -c 8-11 bin/oha --no-tui --output-format json -c 8 -q 100 -z 10s --latency-correction -H "$H" $U > /tmp/ak-r2.json 2>/dev/null
  python3 - $r,$v $(( (y-x)/8 )) <<'Q' >> $O
import json,sys
a,b=(json.load(open('/tmp/ak-r%d.json'%i)) for i in (1,2)); f=lambda d,k:d['latencyPercentiles'][k]*1e3
bad=sum(n for d in (a,b) for k,n in d['statusCodeDistribution'].items() if k[0]!='2')
print(f"{sys.argv[1]},{int(sys.argv[2])/1000:.1f},{a['summary']['requestsPerSec']:.0f},{f(a,'p50'):.2f},{f(a,'p99'):.2f},{f(b,'p50'):.2f},{f(b,'p99'):.2f},{bad}")
Q
done; done; docker rm -f ak-split-rc ak-split-up ak-split-pgm >/dev/null; echo RC7-DONE

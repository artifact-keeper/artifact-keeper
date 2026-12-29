#!/bin/bash
# server cpu time per request, fixed request count; a and a2 are the same program
cd $WORK; P=18290; echo "round,variant,case,user_us_per_req,sys_us_per_req,bad" > cpu6.csv; echo "round,variant,case,p50_ms,p95_ms,p99_ms,bad" > lat6.csv
mkdir -p up; [ -f up/3999.bin ] || for i in $(seq 1 3999); do head -c 65536 /dev/urandom > up/$i.bin; done; chmod -R a+rX up
docker rm -f ak-split-up >/dev/null 2>&1; docker run -d --name ak-split-up --cpuset-cpus 12-13 --network ak-split-net -v $PWD/up:/usr/share/nginx/html:ro nginx:alpine >/dev/null
[ -n "$VS" ] && V=($VS) || V=(a p2y a2 sy p2)
for r in $(seq 1 ${ROUNDS:-15}); do for j in 0 1 2 3 4; do v=${V[$(((r+j*(r%4+1))%5))]}
  docker rm -f ak-split-spd >/dev/null 2>&1
  docker run -d --name ak-split-spd --cpuset-cpus 0-3 --network ak-split-net -p 127.0.0.1:$P:8080 -v $PWD/bin/$v:/ak:ro -e DATABASE_URL=postgresql://registry:registry@ak-split-pg:5432/ak_a -e JWT_SECRET=$JWT_SECRET -e ADMIN_PASSWORD='PocOnly-Admin-12345' -e STORAGE_BACKEND=filesystem -e STORAGE_PATH=/tmp/art -e BIND_ADDRESS=0.0.0.0:8080 -e RUST_LOG=error -e UPSTREAM_ALLOW_PRIVATE_IPS=true -e RATE_LIMIT_ENABLED=false --tmpfs /tmp ak-split-base:local /ak >/dev/null
  for i in $(seq 1 100); do curl -fs -o /dev/null http://127.0.0.1:$P/health && break; sleep 0.5; done
  tok=$(curl -s -XPOST -H 'content-type: application/json' -d '{"username":"admin","password":"PocOnly-Admin-12345"}' http://127.0.0.1:$P/api/v1/auth/login | python3 -c 'import json,sys;print(json.load(sys.stdin)["access_token"])')
  H="Authorization: Bearer $tok"; B=http://127.0.0.1:$P; head -c 65536 /dev/zero > /tmp/ak-b.bin
  curl -s -o /dev/null -XDELETE -H "$H" $B/api/v1/repositories/spd; curl -s -o /dev/null -XPOST -H "$H" -H 'content-type: application/json' -d '{"key":"spd","name":"spd","format":"generic","repo_type":"local"}' $B/api/v1/repositories
  curl -s -o /dev/null -T /tmp/ak-b.bin -H "$H" -H 'content-type: application/octet-stream' $B/api/v1/repositories/spd/artifacts/x/1.0/s.bin
  cg=/sys/fs/cgroup$(cut -d: -f3 /proc/$(docker inspect -f '{{.State.Pid}}' ak-split-spd)/cgroup)/cpu.stat
  u(){ awk '/^user_usec/{a=$2}/^system_usec/{b=$2}END{print a,b}' $cg; }
  t(){ c=$1; n=$2; x=$(u); taskset -c 8-11 bin/oha --no-tui --output-format json -c 8 -n $n -H "$H" $B$3 > /tmp/ak-o.json 2>/dev/null; y=$(u)
    bad=$(python3 -c 'import json;print(sum(n for k,n in json.load(open("/tmp/ak-o.json"))["statusCodeDistribution"].items() if k[0]!="2"))'); [ $c = warm ] || echo "$r,$v,$c,$(echo $x $y $n | awk '{printf "%.1f,%.1f",($3-$1)/$5,($4-$2)/$5}'),$bad" >> cpu6.csv; }
  D=/api/v1/repositories/spd/download/x/1.0/s.bin
  curl -s -o /dev/null -XDELETE -H "$H" $B/api/v1/repositories/rem$r$v; curl -s -o /dev/null -w "remote repo %{http_code}\n" -XPOST -H "$H" -H 'content-type: application/json' -d "{\"key\":\"rem$r$v\",\"name\":\"rem$r$v\",\"format\":\"generic\",\"repo_type\":\"remote\",\"upstream_url\":\"http://ak-split-up\"}" $B/api/v1/repositories
  R=/api/v1/repositories/rem$r$v/download; curl -s -o /dev/null -w "fetch %{http_code} %{size_download}\n" -H "$H" $B$R/3999.bin
  seq 1 3000 | sed "s#.*#$B$R/&.bin#" > /tmp/ak-urls; x=$(u); xargs -P 8 -n 75 curl -sf -H "$H" --parallel-max 1 < <(sed 's#^#-o /dev/null #' /tmp/ak-urls | tr '\n' ' ' ) > /dev/null; rc=$?; y=$(u); echo "$r,$v,remote-first,$(echo $x $y 3000 | awk '{printf "%.1f,%.1f",($3-$1)/$5,($4-$2)/$5}'),$rc" >> cpu6.csv
  t remote-cached 8000 $R/3999.bin
  t warm 5000 $D; t download 12000 $D; t npm 12000 /npm/r-npm/x; t repolist 6000 /api/v1/repositories; t listing 12000 /api/v1/repositories/r-npm/artifacts; t health 20000 /health
  q(){ taskset -c 8-11 bin/oha --no-tui --output-format json -c 8 -q 200 -z 12s --latency-correction -H "$H" $B$2 > /tmp/ak-o.json 2>/dev/null; python3 -c 'import json,sys;d=json.load(open("/tmp/ak-o.json"));l=d["latencyPercentiles"];print(sys.argv[1]+",%.3f,%.3f,%.3f,%d"%(l["p50"]*1e3,l["p95"]*1e3,l["p99"]*1e3,sum(n for k,n in d["statusCodeDistribution"].items() if k[0]!="2")))' $r,$v,$1 >> lat6.csv; }
  q remote-cached $R/3999.bin; q npm /npm/r-npm/x; q download $D
done; done; docker rm -f ak-split-spd ak-split-up >/dev/null; echo DONE

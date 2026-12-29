#!/bin/bash
# server cpu per request for several programs; fresh database in memory for each round; a and a2 are the same program
cd $WORK; [ -n "$NOWAIT" ] || while pgrep -f "^bash cgu.sh" >/dev/null; do sleep 10; done
P=18291; B=http://127.0.0.1:$P; V=(${VS:-a a-cgu4.s a2 sy a-cgu16.s}); O=${OUT:-gate8.csv}; echo "round,variant,case,cpu_us_per_req,p50_ms,p99_ms,bad" > $O; T=$(mktemp -d)
head -c 65536 /dev/urandom > $T/s.bin; head -c 104857600 /dev/urandom > $T/big.bin; head -c 20971520 /dev/urandom > $T/up.bin; mkdir $T/www; cp $T/s.bin $T/www/7.bin; chmod -R a+rX $T
python3 - $T <<'Q'
import json,base64,hashlib,sys,io,tarfile
b=io.BytesIO(); t=tarfile.open(fileobj=b,mode='w:gz'); d=b'{"name":"x","version":"1.0.0"}'; i=tarfile.TarInfo('package/package.json'); i.size=len(d); t.addfile(i,io.BytesIO(d)); t.close(); z=b.getvalue()
json.dump({"_id":"x","name":"x","dist-tags":{"latest":"1.0.0"},"versions":{"1.0.0":{"name":"x","version":"1.0.0","dist":{"shasum":hashlib.sha1(z).hexdigest(),"tarball":"http://localhost/x/-/x-1.0.0.tgz"}}},"_attachments":{"x-1.0.0.tgz":{"content_type":"application/octet-stream","data":base64.b64encode(z).decode(),"length":len(z)}}},open(sys.argv[1]+'/npm.json','w'))
Q
docker rm -f ak-split-pgm ak-split-up ak-split-rc >/dev/null 2>&1
docker run -d --name ak-split-up --cpuset-cpus 12-13 --network ak-split-net -v $T/www:/usr/share/nginx/html:ro nginx:alpine >/dev/null
for r in $(seq 1 ${ROUNDS:-12}); do for j in 0 1 2 3 4; do v=${V[$(((r+j*(r%4+1))%5))]}; docker rm -f ak-split-rc ak-split-pgm >/dev/null 2>&1
  docker run -d --name ak-split-pgm --cpuset-cpus 4-7 --network ak-split-net --tmpfs /var/lib/postgresql:size=4g -e POSTGRES_USER=registry -e POSTGRES_PASSWORD=registry -e POSTGRES_DB=ak postgres:18-alpine -c fsync=off -c synchronous_commit=off -c max_connections=200 >/dev/null; sleep 8
  docker run -d --name ak-split-rc --cpuset-cpus 0-3 --network ak-split-net -p 127.0.0.1:$P:8080 -v $PWD/bin/$v:/ak:ro -e DATABASE_URL=postgresql://registry:registry@ak-split-pgm:5432/ak -e JWT_SECRET=$JWT_SECRET -e ADMIN_PASSWORD='PocOnly-Admin-12345' -e STORAGE_BACKEND=filesystem -e STORAGE_PATH=/tmp/art -e BIND_ADDRESS=0.0.0.0:8080 -e RUST_LOG=error -e UPSTREAM_ALLOW_PRIVATE_IPS=true -e RATE_LIMIT_ENABLED=false --tmpfs /tmp:size=6g ak-split-base:local /ak >/dev/null
  for i in $(seq 1 200); do curl -fs -o /dev/null $B/health && break; sleep 0.5; done
  tok=$(curl -s -XPOST -H 'content-type: application/json' -d '{"username":"admin","password":"PocOnly-Admin-12345"}' $B/api/v1/auth/login | python3 -c 'import json,sys;print(json.load(sys.stdin)["access_token"])'); H="Authorization: Bearer $tok"; J='content-type: application/json'
  c(){ curl -s -o $T/r.txt -w "%{http_code} " "$@"; }
  { echo -n "$r $v setup: "; for k in "g generic" "r-npm npm"; do set -- $k; c -XPOST -H "$H" -H "$J" -d "{\"key\":\"$1\",\"name\":\"$1\",\"format\":\"$2\",\"repo_type\":\"local\"}" $B/api/v1/repositories; done
  c -XPOST -H "$H" -H "$J" -d '{"key":"rem","name":"rem","format":"generic","repo_type":"remote","upstream_url":"http://ak-split-up"}' $B/api/v1/repositories
  c -T $T/s.bin -H "$H" $B/api/v1/repositories/g/artifacts/x/1.0/s.bin; c -T $T/big.bin -H "$H" $B/api/v1/repositories/g/artifacts/x/1.0/big.bin
  c -XPUT -H "$H" -H "$J" --data-binary @$T/npm.json $B/npm/r-npm/x; c -H "$H" $B/api/v1/repositories/rem/download/7.bin
  c -XPOST -H "$H" -H "$J" -d '{"name":"bench","scopes":["read:artifacts","read:repositories"]}' $B/api/v1/auth/tokens; AT=$(python3 -c 'import json;d=json.load(open("'$T'/r.txt"));print(d.get("token") or d.get("api_token") or "")' 2>/dev/null); echo "token ${#AT}"; }
  cg=/sys/fs/cgroup$(cut -d: -f3 /proc/$(docker inspect -f '{{.State.Pid}}' ak-split-rc)/cgroup)/cpu.stat; u(){ awk '/^usage_usec/{print $2}' $cg; }
  t(){ k=$1; n=$2; cc=$3; shift 3; x=$(u); taskset -c 8-11,14-15 bin/oha --no-tui --output-format json -c $cc -n $n "$@" > $T/o.json 2>$T/e.txt; y=$(u); [ $k = warm ] || python3 -c 'import json,sys;d=json.load(open(sys.argv[1]));l=d["latencyPercentiles"];s=d["statusCodeDistribution"];print(sys.argv[2]+",%.1f,%.3f,%.3f,%d"%((int(sys.argv[4])-int(sys.argv[3]))/int(sys.argv[5]),(l["p50"] or 0)*1e3,(l["p99"] or 0)*1e3,int(sys.argv[5])-sum(n for k,n in s.items() if k[0]=="2")))' $T/o.json $r,$v,$k $x $y $n >> $O; }
  D=$B/api/v1/repositories/g/download/x/1.0
  t warm 4000 8 -H "$H" $D/s.bin; t download 10000 8 -H "$H" $D/s.bin; t npm 10000 8 -H "$H" $B/npm/r-npm/x; t repolist 6000 8 -H "$H" $B/api/v1/repositories
  t token-npm 8000 8 -H "Authorization: Bearer $AT" $B/npm/r-npm/x; t remote-cached 6000 8 -H "$H" $B/api/v1/repositories/rem/download/7.bin
  t big-download 60 4 -H "$H" $D/big.bin; t upload 60 4 -m PUT -D $T/up.bin -H "$H" --rand-regex-url "http://127[.]0[.]0[.]1:$P/api/v1/repositories/g/artifacts/u/[a-z0-9]{14}/f[.]bin"
done; done; docker rm -f ak-split-rc ak-split-up ak-split-pgm >/dev/null; rm -rf $T; echo GATE8-DONE

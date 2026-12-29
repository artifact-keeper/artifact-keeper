import json,re,urllib.request,urllib.error,hashlib,collections
V={'a':18281,'p2x':18282,'sx':18283}
spec=json.load(open('rt/a.json')); U='00000000-0000-4000-8000-000000000001'
def call(port,m,path,body=None,tok=None,ct='application/json',raw=False):
    h={}
    if tok: h['Authorization']='Bearer '+tok
    if body is not None: h['Content-Type']=ct; body=body if raw else json.dumps(body).encode()
    r=urllib.request.Request(f'http://127.0.0.1:{port}{path}',data=body,headers=h,method=m)
    try:
        with urllib.request.urlopen(r,timeout=30) as x: return x.status,x.read()
    except urllib.error.HTTPError as e: return e.code,e.read()
    except Exception as e: return type(e).__name__,b''
T={}
for v,p in V.items():
    s,b=call(p,'POST','/api/v1/auth/login',{'username':'admin','password':'PocOnly-Admin-12345'}); T[v]=json.loads(b).get('access_token') if s==200 else None; print(v,'login',s,b[:120] if s!=200 else '')
fm=[]
for n,x in spec['components']['schemas'].items():
    if n in('RepositoryFormat',): fm=x.get('enum',[])
if not fm:
    import re as _r; fm=sorted(set(_r.findall(r'^\s+([A-Z]\w+),',open('a/backend/src/models/repository.rs').read().split('pub enum RepositoryFormat')[1].split('}')[0],_r.M))); fm=[f.lower() for f in fm]
C=collections.defaultdict(dict)
def norm(b):
    t=b.decode('utf8','replace'); t=re.sub(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}','U',t); t=re.sub(r'\d{4}-\d\d-\d\d[T ][\d:.]+(Z|\+00:00)?','D',t); t=re.sub(r':1828\d','',t); return t
for v,p in V.items():
    for f in fm:
        k=f"r-{f.replace('_','-')}"
        C['create '+f][v]=call(p,'POST','/api/v1/repositories',{'key':k,'name':k,'format':f,'repo_type':'local'},T[v])
        r=call(p,'PUT',f'/api/v1/repositories/{k}/artifacts/x/1.0/x-1.0.bin',b'hello '+f.encode(),T[v],'application/octet-stream',True); C['put '+f][v]=r
        for q in (f'/api/v1/repositories/{k}',f'/api/v1/repositories/{k}/artifacts',f'/api/v1/repositories/{k}/download/x/1.0/x-1.0.bin',f'/{f}/{k}/',f'/{f}/{k}/x',f'/{f}/{k}/index.json',f'/{f}/{k}/simple/',f'/{f}/{k}/x/1.0/x-1.0.bin'): C['GET '+q][v]=call(p,'GET',q,None,T[v])
    for path,ops in spec['paths'].items():
        if 'get' in ops:
            q=re.sub(r'\{(\w+)\}',lambda m:'r-npm' if m[1] in('key','repo_key','repo') else U if 'id' in m[1] else 'x',path)
            if re.search(r'stream|events|sse|/livez',q): continue
            C['GET '+q][v]=call(p,'GET',q,None,T[v]); C['anon '+q][v]=call(p,'GET',q)
st=collections.Counter(); ds=[]; db=[]
for k,r in C.items():
    st[r['a'][0]]+=1
    for v in('p2x','sx'):
        if r[v][0]!=r['a'][0]: ds.append((k,v,r['a'][0],r[v][0]))
        elif norm(r[v][1])!=norm(r['a'][1]): db.append((k,v))
print('formats',len(fm),'requests per program',len(C),'answers',dict(st)); print('status differences',len(ds),ds[:10]); print('body differences',len(db),[x[0] for x in db][:30])
for k,v in db[:3]: print(k,v,'\n A',norm(C[k]['a'][1])[:300],'\n B',norm(C[k][v][1])[:300])

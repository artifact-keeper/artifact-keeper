import pickle,collections,re,itertools,random,sys,statistics as st
rows,com=pickle.load(open('g.pkl','rb')); N=len(rows)
sys.path.insert(0,'.')
cats=[r[0] for r in rows]; sz=[r[4] for r in rows]; prod=[r[5] for r in rows]; E=[r[8] for r in rows]
HOMEALL=True
PR=[k for k in range(N) if prod[k]]
SA=[('scan',r'scan|sbom|grype|incus|openscap|trivy|quarantine|vuln|finding|advisor|dependency_track|cpe|package_anal|pypi_anal|model_file|quality|metadata_check|helm_lint|spdx|kev|epss|component'),
 ('ident',r'auth|ldap|saml|oidc|sso|totp|token|user|role|permission|group|password|guest|session|device|account|email|smtp|notif|audit|project|encrypt|signing|crypto|scim'),
 ('proxy',r'^proxy|upstream|age_gate|egress|ssrf|http_client|circuit|cache|env_proxy'),
 ('formats',r'curation|conda|npm|rpm|debian|maven|index|version_order|pub|cran|cargo|oci|manifest|mcp|wasm|plugin'),
 ('store',r'artifact|repository|storage|package|quota|trash|lifecycle|download|promotion|retention|backup|migration|metrics|search'),('ops',r'')]
WA=[('w_oci',r'^oci|^image|^incus|^docker'),('w_conda',r'^conda'),('w_jsjvm',r'^npm|^maven|^jvm|^gradle|^sbt|^ivy|^cocoa|^swift|^vscode|^jetbrains|^openvsx'),
 ('w_langs',r'^pypi|^nuget|^cargo|^composer|^rubygems|^gem|^hex|^pub$|^cran|^go|^conan|^hugging|^mlmodel|^ansible|^puppet|^chef|^protobuf|^terraform|^helm|^lfs|^git|^bazel'),
 ('w_ospkg',r'^debian|^rpm|^alpine|^pacman|^zypper|^opkg|^generic|^vagrant|^p2|^upload|^artifact|^download|^browse|^tree|^search|^package'),('w_admin',r'')]
APP={'cli','grpc','ci_test_surface','api:routes','api:openapi','api:serve','api:route_inventory','s:mcp_resolver'}
def area(c):
    n=c.split(':')[-1]
    if c in APP: return 'app'
    if c.startswith('s:'): return next(a for a,r in SA if re.search(r,n))
    if c.startswith('h:') and n!='mod': return next(a for a,r in WA if re.search(r,n))
    if c[:2] in('h:','mw') or c.startswith('api:'): return 'w_base'
    return 'core'
A0=[area(c) for c in cats]
def masks(own,E,sel):
    """areas of every transitive user of each item"""
    m={k:{own[k]} for k in sel}; w=list(sel); s=set(sel)
    while w:
        x=w.pop()
        for y in E[x]:
            if y in s and not m[x]<=m[y]: m[y]=m[y]|m[x]; w.append(y)
    return m
def layout(own,order,shared,E):
    """order: crate order bottom to top; shared: {name:set(areas)} -> items used by >=2 of the areas land in name"""
    rk={a:i for i,a in enumerate(order)}; m=masks(own,E,PR); lab={}
    for k in PR:
        t=set(m[k])
        for nm,ar in shared.items():
            if len(t&ar)>=2: t.add(nm)
        lab[k]=min(t,key=rk.get)
    return lab
def evalu(lab,order,E,pub=None,name='',sep=False):
    d=collections.defaultdict(set)
    for k in PR:
        for y in E[k]:
            if y in lab and lab[y]!=lab[k]: d[lab[k]].add(lab[y])
    rk={a:i for i,a in enumerate(order)}
    names=[a for a in order if any(lab[k]==a for k in PR)] if 0 else [a for a in order if a in set(lab.values())]
    d['app']=set(names)-{'app'}; clo={}
    for n in names:
        s=set()
        for x in d[n]:
            assert rk[x]<rk[n],(n,x); s|={x}|clo[x]
        clo[n]=s
    # tests: lowest crate that sees everything they need
    need={}; T=[k for k in range(N) if not prod[k]]; us=collections.defaultdict(list)
    for k in T:
        need[k]={lab[y] for y in E[k] if y in lab}
        for y in E[k]:
            if not prod[y]: us[y].append(k)
    hm=collections.defaultdict(collections.Counter)
    for k in PR: hm[rows[k][6]][lab[k]]+=sz[k]
    for k in T:
        if rows[k][6] in hm and (HOMEALL or not us[k]): need[k]=need[k]|{hm[rows[k][6]].most_common(1)[0][0]}
    w=list(T)
    while w:
        x=w.pop()
        for u in us[x]:
            if not need[x]<=need[u]: need[u]=need[u]|need[x]; w.append(u)
    full=dict(lab)
    cache={}
    for k in T:
        f=frozenset(need[k])
        if f not in cache: cache[f]=next(n for n in names if f<=clo[n]|{n})
        full[k]=cache[f]
    P=collections.Counter(); W=collections.Counter()
    for k,l in full.items(): W[l]+=sz[k]; P[l]+=sz[k] if prod[k] else 0
    def cost(reb):  # seconds-ish on 4 cpus: list schedule, dependents may start after 40% of a crate
        t={};free=[0]*4
        for n in names:
            if n not in reb: t[n]=0; continue
            s=max([t.get(x,0) for x in d[n]]+[0]); i=min(range(4),key=lambda i:free[i]); s=max(s,free[i]); c=P[n]+W[n]; free[i]=s+c; t[n]=s+.4*P[n]
        return max(free)
    tot=cost(set(names)); TT=sum(W.values()); r1=[];r2=[];pr=[]; PT=sum(P.values())
    for h,it,fs,lock in com:
        if not(fs or lock): continue
        hit={full[k] for k in it}
        if lock or (fs and not it): hit=set(names) if lock else hit
        if not hit: continue
        reb=hit|{n for n in names if clo[n]&hit}
        if sep and not lock:
            hp={full[k] for k in it if prod[k]}; hs={full[k] for k in it if not prod[k] and any(full[u]!=full[k] for u in us[k])}
            reb=hit|{n for n in names if clo[n]&(hp|hs)}
        r1.append(sum(W[n] for n in reb)/TT); r2.append(cost(reb)/tot); pr.append(sum(P[n] for n in reb)/PT)
    q=lambda r,x:100*sum(v<=x for v in r)/len(r)
    print('%-34s crates %2d biggest %4.1f%% full-build %.2f | rebuilt mean %.0f%% median %.0f%%, <=25%%: %.0f%%, everything: %.0f%% | wall mean %.2f'%(name,len(names),100*max(P.values())/PT,tot/(2*PT+TT-PT) ,100*st.mean(r1),100*st.median(r1),q(r1,.25),100-q(r1,.98),st.mean(r2)*tot/(TT+PT)))
    return names,P,W,d,st.mean(r1),clo
if __name__=='__main__':
    web=[a for a,_ in WA]; svc=[a for a,_ in SA]
    cur=lambda f:[f.get(a,a) for a in A0]
    # one crate / B
    one=cur({a:'app' for a in set(A0)}); evalu(layout(one,['app'],{},E),['app'],E,name='today')
    b=cur({**{a:'svc' for a in svc},**{a:'web' for a in web+['w_base']}}); o=['core','svc','web','app']; evalu(layout(b,o,{},E),o,E,name='B: 4 layers')
    base=['ident','proxy','scan','formats','store','ops','w_base',*web]
    mods=[r[1] for r in rows]
    def own2(split):
        o=list(A0)
        for k in range(N):
            if A0[k]!='core': continue
            q=mods[k]
            if 'back' in split and q.startswith(('storage::s3','storage::gcs','storage::azure','storage::filesystem','storage::registry')): o[k]='backends'
            if 'migr' in split and cats[k] in('migration_repair','migration_compat','migration_safety'): o[k]='migrate'
            if 'fmt' in split and cats[k]=='formats': o[k]='fmtlib'
            if 'cfg' in split and cats[k]=='config': o[k]='config'
        return o
    def D(name,split=(),seams=(),sep=True,mp={}):
        own=own2(split); E2=E; xs=[]
        if seams:
            E2=[list(x) for x in E]; hot={k for k in PR if cats[k] in seams}; body={k for k in hot if rows[k][3] in('impl','fn')}
            for k in PR:
                if k not in body: E2[k]=[y for y in E2[k] if y not in body]
            for k in body: own[k]='x_'+seams[cats[k]]
            xs=sorted({'x_'+v for v in seams.values()})
        own=[mp.get(a,a) for a in own]; ws={mp.get(a,a) for a in web}
        o=['core','config','fmtlib',*base,'backends','migrate',*xs,'app']; q=[]
        for a in o:
            a=mp.get(a,a)
            if a not in q: q.append(a)
        lab=layout(own,q,{'w_base':ws|set(xs)},E2)
        try: return evalu(lab,q,E2,name=name,sep=sep)
        except AssertionError as e: print(name,'cycle',e)
    D('D now',sep=False); D('D, tests in own files'); 
    f=('back','migr'); D('  + backends, migrate out of core',f); D('  + formats lib out too',f+('fmt',)); D('  + config out too',f+('fmt','cfg'))
    H={'s:proxy_service':'proxy','s:scanner_service':'scan','h:proxy_helpers':'pweb','s:artifact_service':'store','s:scan_result_service':'scan','s:repository_service':'store','s:auth_service':'ident'}
    f=f+('fmt',)
    for nm in (['s:proxy_service'],['s:proxy_service','s:scanner_service'],['s:proxy_service','s:scanner_service','h:proxy_helpers'],list(H)): D('  + interface: '+','.join(H[x] for x in nm),f,{x:H[x] for x in nm})
    pk={'w_oci':'pk1','w_conda':'pk1','w_jsjvm':'pk1','w_ospkg':'pk1','w_langs':'pk2'}
    x=D('F+: ~12, two format groups',f,mp=pk); print({n:'%.1f'%(100*x[1][n]/sum(x[1].values())) for n in x[0]})
    x=D('S: ~9',f,mp={**pk,'store':'svc','ops':'svc','formats':'svc','migrate':'app','backends':'app','fmtlib':'fmtlib'}); print({n:'%.1f'%(100*x[1][n]/sum(x[1].values())) for n in x[0]})
    x=D('S+3 interfaces',f,{x:H[x] for x in ['s:proxy_service','s:scanner_service','h:proxy_helpers']},mp={**pk,'store':'svc','ops':'svc','formats':'svc','migrate':'app','backends':'app'})

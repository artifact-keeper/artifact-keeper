import sys,os,re,collections,importlib.util
sys.setrecursionlimit(9999)
sp=importlib.util.spec_from_file_location('lay','scripts/ci/layering.py'); L=importlib.util.module_from_spec(sp); sp.loader.exec_module(L)
ts=L.load_shards(); mods,_,per=ts.scan('backend/src'); tf={m['body_file'] for m in mods if m['body_file']}
def unit_of_path(parts):
    if not parts: return None
    p0=parts[0]
    if p0=='api' and len(parts)>2 and parts[1] in('handlers','middleware'): return 'h:' +parts[2] if parts[1]=='handlers' else 'mw:'+parts[2]
    if p0=='api': return 'api:'+(parts[1] if len(parts)>1 else 'mod')
    if p0=='services' and len(parts)>1: return 's:'+parts[1]
    return p0
units=set();size=collections.Counter();txt={}
for rel,(lines,m) in per.items():
    if rel in tf or rel in('lib.rs',): continue
    parts=[x for x in rel[:-3].split('/')]; 
    if parts[-1]=='mod': parts=parts[:-1]+(['mod'] if len(parts)<=2 or parts[:2]==['api','handlers'] and len(parts)==3 else [])
    u=unit_of_path(parts); t=L.production_text(L.strip('\n'.join(lines)).split('\n'),m)
    raw='\n'.join(lines)
    units.add(u); size[u]+=len(re.sub(r'\s+',' ',t)); txt.setdefault(u,[]).append((parts,t))
def expand(text,i,prefix):
    """paths from text at i (after 'prefix::')"""
    m=re.compile(r'\s*(\w+)').match(text,i)
    if text[i:i+1]=='{':
        d=0;j=i;item='';res=[]
        items=[]
        while j<len(text):
            c=text[j]
            if c=='{':
                d+=1
                if d>1:item+=c
            elif c=='}':
                d-=1
                if d==0: items.append(item);break
                item+=c
            elif c==',' and d==1: items.append(item);item=''
            else:item+=c
            j+=1
        for it in items:
            it=it.strip()
            if it: res+=expand(it,0,prefix)
        return res
    if not m: return [prefix]
    seg=m.group(1); k=m.end()
    if text[k:k+2]=='::' and len(prefix)<3: 
        return expand(text,k+2+ (len(text[k+2:])-len(text[k+2:].lstrip())),prefix+[seg])
    return [prefix+[seg]]
G=collections.defaultdict(collections.Counter)
def resolve(p):
    u=unit_of_path(p)
    if u in units: return u
    if p[0]=='api' and len(p)>1 and p[1] in('handlers','middleware'): 
        return ('h:mod' if p[1]=='handlers' else 'mw:mod')
    if p[0]=='api': return 'api:mod'
    if p[0]=='services': return 's:mod'
    return p[0] if p[0] in units else None
for u,fs in txt.items():
    for parts,t in fs:
        for m in re.finditer(r'\bcrate::',t):
            for p in expand(t,m.end(),[]):
                v=resolve(p)
                if v and v!=u: G[u][v]+=1
        for m in re.finditer(r'\b((?:super::)+)',t):
            up=m.group(1).count('super'); base=parts[:-up] if len(parts)>=up else []
            if parts[-1]=='mod': base=parts[:-1-up+0] 
            if not base: continue
            for p in expand(t,m.end(),list(base)):
                v=resolve(p)
                if v and v!=u: G[u][v]+=1
# SCC
idx={};low={};st=[];on=set();C=[]
def dfs(v):
    idx[v]=low[v]=len(idx);st.append(v);on.add(v)
    for w in G[v]:
        if w not in idx: dfs(w);low[v]=min(low[v],low[w])
        elif w in on: low[v]=min(low[v],idx[w])
    if low[v]==idx[v]:
        c=[]
        while 1:
            w=st.pop();on.discard(w);c.append(w)
            if w==v:break
        C.append(c)
for u in units:
    if u not in idx: dfs(u)
T=sum(size.values()); print('units',len(units),'prod bytes(no comments/strings) %.1fMB'%(T/1e6))
g=lambda k:sum(s for u,s in size.items() if u.startswith(k))
print('handlers %.1f services %.1f middleware %.1f api-other %.1f rest %.1f'%tuple(x/1e6 for x in(g('h:'),g('s:'),g('mw:'),g('api:'),T-g('h:')-g('s:')-g('mw:')-g('api:'))))
for c in sorted(C,key=lambda c:-sum(size[u] for u in c))[:4]: print('cycle of',len(c),'modules, %.0f%% of code'%(100*sum(size[u] for u in c)/T), 'handlers',sum(u[0:2]=='h:' for u in c),'services',sum(u[:2]=='s:' for u in c))
def largest(rem):
    global idx,low,st,on,C
    idx={};low={};st=[];on=set();C=[]
    for u in units:
        if u in rem: continue
        if u not in idx: dfs2(u,rem)
    b=max(C,key=lambda c:sum(size[x] for x in c)); return len(b),100*sum(size[x] for x in b)/T
def dfs2(v,rem):
    idx[v]=low[v]=len(idx);st.append(v);on.add(v)
    for w in G[v]:
        if w in rem: continue
        if w not in idx: dfs2(w,rem);low[v]=min(low[v],low[w])
        elif w in on: low[v]=min(low[v],idx[w])
    if low[v]==idx[v]:
        c=[]
        while 1:
            w=st.pop();on.discard(w);c.append(w)
            if w==v:break
        C.append(c)
inn=collections.Counter(); fan=collections.Counter()
for u in G:
    for v,n in G[u].items(): inn[v]+=1
print('most used:',[(u,n) for u,n in inn.most_common(14)])
print('biggest:',[(u,round(size[u]/1e3)) for u,_ in size.most_common(14)])
up=collections.Counter()
for u in G:
    if u.startswith('s:'):
        for v,n in G[u].items():
            if v[:2] in('h:','mw','ap'): up[v]+=n
print('services reach up into:',sum(up.values()),up.most_common(14))
print('cross-handler refs:',sum(n for u in G if u[:2]=='h:' for v,n in G[u].items() if v[:2]=='h:'), collections.Counter({v:sum(G[u][v] for u in G if u[:2]=='h:') for v in units if v[:2]=='h:'}).most_common(10))
# drop service->api edges
sv=collections.defaultdict(collections.Counter,{k:collections.Counter(v) for k,v in G.items()})
for u in G:
    if u.startswith('s:') or u in('config','error','telemetry','db','formats','storage','util','models'):
        for v in list(G[u]):
            if v[:2] in('h:','mw') or v.startswith('api:') or (not u.startswith('s:') and v.startswith('s:')): del G[u][v]
print('after removing upward refs: biggest cycle (modules, %code)',largest(set()))
b=max(C,key=lambda c:sum(size[x] for x in c)); print(' services in it',sum(x[:2]=='s:' for x in b),'handlers',sum(x[:2]=='h:' for x in b))
sc=[c for c in C if any(x[:2]=='s:' for x in c)]; sc.sort(key=lambda c:-sum(size[x] for x in c)); print(' service cycles',[(len(c),round(100*sum(size[x] for x in c)/T,1)) for c in sc[:4]])
rem=set()
S=[u for u in units]
for _ in range(8):
    best=min((largest(rem|{u})[1],u) for u in b if u not in rem); rem.add(best[1]); print('  also cut free',best[1],'-> biggest cycle %.1f%%'%best[0])

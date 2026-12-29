"""python3 gen.py <b|c> <src repo> <out repo copy>: write the split crates (throwaway proof of concept)."""
import sys,os,shutil,json
os.environ['SRC_ROOT']=sys.argv[2]
from graph import *
from labels import *
V,SRCR,OUT=sys.argv[1:4]
PFX='artifact_keeper_backend_'
from testlab import prepare
imp,ALL,P,hooks,Q,lab,names,clo,direct,conf=prepare(V)
assert not conf,conf[:3]
qs=set(Q); sz=collections.Counter()
for i in P: sz[lab[i]]+=size(i)
T=sum(sz.values())
TS='any(test, feature = "test-support")'
# test helpers another crate's tests use must be real items of a test-support build
xneed=set()
for i in Q:
    for y in nxt(i,imp):
        if y in qs and lab[y]!=lab[i]: xneed.add(y)
w=list(xneed)
while w:
    x=w.pop()
    for y in nxt(x,imp):
        if y in qs and y not in xneed: xneed.add(y); w.append(y)
for n in names: print('%-14s %5.1f%%  needs %s'%(n,100*sz[n]/T,' '.join(sorted(direct[n]))))
def subtree(pred):
    s=set()
    for p,m in MODS.items():
        if pred(m):
            for k in range(len(p)+1): s.add(p[:k])
    return s
own={n:subtree(lambda m:any(lab.get(i)==n for i in m.items)) for n in names}
macro=subtree(lambda m:any(i.kind=='macro_rules!' and not m.test for i in m.items))
def live(p): return True
tree={}
for n in names:
    s=set(own[n])|macro
    for d in clo[n]: s|=own[d]
    if n=='app': s=set(MODS)
    tree[n]={p for p in s if live(p)}
def fixcfg(t):
    c=strip(t); ed=[]
    for m in re.finditer(r'#\[cfg\(ak_test_shard[^\]]*\)\]\s*',c): ed.append((m.start(),m.end(),''))
    for m in re.finditer(r'#\[cfg\(all\(test,\s*ak_test_shard[^\]]*\)\)\]',c): ed.append((m.start(),m.end(),f'#[cfg({TS})]'))
    for m in re.finditer(r'\bcfg(!?)\((not\()?test\)',c): ed.append((m.start(),m.end(),f'cfg{m.group(1)}({m.group(2) or ""}{TS})'))
    for x,y,r in sorted(ed,reverse=True): t=t[:x]+r+t[y:]
    return t
def place(it,m):
    t=pubify(it); f=m.file.split('#')[0]
    cc=strip(t)
    def inc(k):
        z=k.group(3)
        if not cc.startswith('include_',k.start(2)): return k.group(0)
        if z.startswith('/') : return k.group(0)
        return f'{k.group(1)}{k.group(2)}!("/app/orig/'+os.path.relpath(os.path.normpath(os.path.join(os.path.dirname(f),z)),SRCR)+'")'
    t=re.sub(r'()\b(include_str|include_bytes)!\(\s*"([^"]+)"\s*,?\s*\)',inc,t)
    t=t.replace('env!("CARGO_MANIFEST_DIR")','"/app/orig/backend"')
    if it in qs:
        t=re.sub(r'#\[cfg\(test\)\]\s*','',t,count=1) if not m.test else t
        t=('#[cfg(test)]\n' if it not in xneed else f'#[cfg({TS})]\n')+fixcfg(t)
    else: t=fixcfg(t)
    return t
def acc(n,x): return lab.get(x)==n or lab.get(x) in clo[n] and (x not in qs or x in xneed)
MAC={}
for p,m in MODS.items():
    for i in m.items:
        if i.kind=='macro_rules!' and m.test: MAC.setdefault(i.name,set()).add(p)
for i in ALL:
    for z in set(re.findall(r'\b(\w+)!\s*[({\[]',i.clean)):
        for p in MAC.get(z,()):
            tree[lab[i]]|={p[:k] for k in range(len(p)+1)}
for n in names:
    for p,m in MODS.items():
        if p in tree[n] or not live(p): continue
        hit=any(pub and it.clean.startswith('pub') and (lambda r: r is None and q[0] not in('crate','self','super') or r and (r[0]=='item' and any(acc(n,x) for x in r[1]) or r[0]=='mod' and r[1] in tree[n]))(resolve(p,list(q))) for q,pub,it in list(m.imports.values())+[(g[0],g[1],g[2]) for g in m.globs])
        if hit: tree[n]|={p[:k] for k in range(len(p)+1)}
VISRE=re.compile(r'pub(?:\s*\([^)]*\))?\s+')
def depth1(clean,o):
    d=0
    for j in range(o,len(clean)):
        c=clean[j]
        if c in '([{': d+=1
        elif c in ')]}':
            d-=1
            if d==0: return
        yield j,c,d
def pubify(it):
    off=len(it.text)-len(it.clean)   # clean covers [s:e] after attrs, text from doc start
    t=it.text; c=it.clean; ed=[]     # (pos in c, dellen, insert)
    def vis(pos):
        m=VISRE.match(c,pos)
        if m: ed.append((pos,m.end()-pos,'pub '))
        else: ed.append((pos,0,'pub '))
    if it.kind in('fn','struct','enum','trait','union','type','static') or it.kind=='const' and it.name!='_': vis(0)
    if it.kind in('struct','union'):
        e=re.search(r'[{(;]',re.sub(r'\bwhere\b[^{;]*',lambda m:' '*len(m.group(0)),c))
        # generics may hold parens rarely
        nmend=re.search(r'\b(struct|union)\s+\w+',c).end(); e=re.compile(r'[{(;]').search(re.sub(r'\bwhere\b[^{;]*',lambda m:' '*len(m.group(0)),c),nmend)
        o=e.start()
        if c[o]!=';':
            start=True;ang=0;skip=-1
            for j,ch,d in depth1(c,o):
                if j<=skip or j==o: continue
                if start:
                    if ch.isspace(): continue
                    if ch=='#': skip=skip_balanced(c,c.index('[',j))-1; continue
                    if ch in ')}': break
                    vis(j); start=False
                if d==1:
                    if ch=='<': ang+=1
                    elif ch=='>' and c[j-1] not in '-=': ang-=1
                    elif ch==',' and ang==0: start=True
    if it.kind=='impl':
        o=c.index('{'); h=c[:o]
        if not re.search(r'\sfor\s+(?!<)',re.split(r'\bwhere\b',h)[0]):
            for a,s,e,k,nm in split_items(c[o+1:-1]):
                if k in('fn','const','type'): vis(o+1+s)
    if it.kind=='call' and it.name.endswith(('task_local!','thread_local!')):
        for m in re.finditer(r'(pub(?:\s*\([^)]*\))?\s+)?\bstatic\s+(?=\w+\s*:)',c): ed.append((m.start(),len(m.group(1) or ''),'pub '))
    for pos,dl,ins in sorted(ed,reverse=True): t=t[:off+pos]+ins+t[off+pos+dl:]
    return t
def vis_macro(t):
    t=re.sub(r'(?m)^(\s*)(static|fn|struct) \$name(?=:|;|\(\))',r'\1pub \2 $name',t); return t
def uses(m,it,n):
    raw=it.clean; attr=it.text[:len(it.text)-len(it.clean)]
    attr='\n'.join(l for l in attr.split('\n') if l.strip().startswith('#')); v=VISRE.match(raw)
    body=re.sub(r'^'+VIS+r'use\s+','',raw).rstrip(';').strip(); out=[]
    attr=fixcfg(attr)
    pre='::' if body.startswith('::') else ''
    attr0=attr
    for p,nm in expand_use(body):
        ta=''; attr=attr0
        r=resolve(m.path,list(p)) if p else None; vv='pub ' if v else ''
        if r and r[0]=='item':
            if r[1][0].kind=='macro_rules!' and r[1][0].mod not in tree[n]: continue
            if r[1][0].kind=='macro_rules!': vv='pub(crate) ' if v else ''
            elif not any(acc(n,x) for x in r[1]): continue
            elif all(lab.get(x)==n and x in qs and x not in xneed for x in r[1]): ta='#[cfg(test)]\n'
        if r and r[0]=='mod' and r[1] not in tree[n]: continue
        attr=ta+attr0
        if nm=='*': out.append(f'{attr}\n{vv}use {pre}{"::".join(p)}::*;')
        else:
            q=(['r#pub'] if False else []) or [('r#pub' if s=='pub' else s) for s in p]
            al='' if nm==p[-1] else f' as {nm}'
            if len(q)==1 and not al and r is None and not v: out.append(f'{attr}\nuse {pre}{q[0]};')
            elif q[-1]=='self' and len(q)>1: out.append(f'{attr}\n{vv}use {pre}{"::".join(q[:-1])}::{{self}};')
            else: out.append(f'{attr}\n{vv}use {pre}{"::".join(q)}{al};')
    return '\n'.join(out)
def render(n,p):
    m=MODS[p]; o=[]
    if p==(): o.append('#![allow(warnings, clippy::all)]\n#![recursion_limit = "256"]')
    for d in sorted(clo[n],key=names.index):
        if p in tree[d]: o.append('#[allow(unused_imports)]\npub use '+'::'.join([PFX+d]+[('r#pub' if s=='pub' else s) for s in p])+'::*;')
    here=p in own[n]
    if m.test:
        got=set()
        locals_={i.name for i in m.items if lab.get(i)==n}|set(m.imports)
        for i in m.items:
            if i in lab and lab[i] in clo[n] and i.name and i.kind not in('impl','call') and i.name!='_' and i.name not in got and i.name not in locals_ and (i not in qs or i in xneed):
                got.add(i.name); o.append(f'#[allow(unused_imports)]\npub use {PFX}{lab[i]}::{"::".join(("r#pub" if s=="pub" else s) for s in p)}::{i.name};')
    for it in m.items:
        if it.kind=='use':
            if here or it.clean.startswith('pub'): o.append(uses(m,it,n))
        elif it.kind=='mod':
            nm=it.name.replace('r#',''); q=p+(nm,)
            if q not in tree[n]: continue
            a=(f'#[cfg({TS})]\n' if MODS[q].test else '')+('#[macro_use]\n' if 'macro_use' in it.text else '')
            write(n,q); o.append(f'{a}pub mod {it.name};')
        elif it.kind=='macro_rules!': o.append(re.sub(r'include_str!\((\$\w+)\)',lambda k:'include_str!(concat!("/app/orig/'+os.path.relpath(os.path.dirname(m.file.split('#')[0]),SRCR)+'/", '+k.group(1)+'))',fixcfg(vis_macro(it.text))))
        elif lab[it]==n: o.append(place(it,m))
    return '\n\n'.join(x for x in o if x.strip())+'\n'
def cdir(n): return OUT+'/backend' if n=='app' else f'{OUT}/backend/crates/{n}'
stat={}
def write(n,p):
    f=cdir(n)+'/src/'+('/'.join(p) if p else 'lib')+'.rs'
    os.makedirs(os.path.dirname(f),exist_ok=True)
    s=render(n,p); stat[n]=stat.get(n,0)+len(s); open(f,'w').write(s)
ct=open(SRCR+'/backend/Cargo.toml').read()
dev=ct[ct.index('[dev-dependencies]')+18:]; dev=dev[:dev.index('\n[')] if '\n[' in dev else dev
feat=ct[ct.index('[features]'):ct.index('[dependencies]')]
deps=ct[ct.index('[dependencies]'):ct.index('[build-dependencies]')]
rest=ct[ct.index('[build-dependencies]'):]
bdep=rest[:rest.index('[dev-dependencies]')]
OPT={}
import tomllib
dv=tomllib.loads('[d]\n'+dev)['d']; dd=tomllib.loads(deps)['dependencies']; wsd=tomllib.loads(open(SRCR+'/Cargo.toml').read())['workspace']['dependencies']
tsf=[];optl=''
for k,v in dv.items():
    fs=v.get('features',[]) if isinstance(v,dict) else []
    if k in dd or k=='libc': tsf+=[f'{k}/{x}' for x in fs]; continue
    ver=v if isinstance(v,str) else v['version']; tsf.append('dep:'+k)
    optl+=f'{k} = {{ version = "{ver}", optional = true'+(', default-features = false' if isinstance(v,dict) and v.get('default-features') is False else '')+(f', features = {json.dumps(fs)}' if fs else '')+' }\n'
def featfor(n): 
    ds=[d for d in names if d in clo[n]]
    return feat.rstrip()+'\ntest-support = '+json.dumps(tsf+[PFX+d+'/test-support' for d in ds])+'\n\n'
shutil.copytree(SRCR,OUT+'/orig',ignore=shutil.ignore_patterns('.git','target'))
shutil.rmtree(OUT+'/backend/src'); 
for n in names:
    if n!='app': shutil.rmtree(cdir(n),ignore_errors=True)
for n in names:
    os.makedirs(cdir(n)+'/src',exist_ok=True); write(n,())
    if n=='app': continue
    c=cdir(n)
    dl=''.join(f'{PFX}{d} = {{ path = "../{d}" }}\n' for d in names if d in clo[n])
    needs='env!("OUT_DIR")' in ''.join(open(os.path.join(r,f)).read() for r,_,fs in os.walk(c+'/src') for f in fs)
    open(c+'/Cargo.toml','w').write(f'[package]\nname = "{PFX}{n}"\nversion.workspace = true\nedition.workspace = true\nlicense.workspace = true\n'+('' if needs else 'autobenches = false\n')+f'\n[lib]\ndoctest = false\n\n{featfor(n)}\n'+deps.replace('path = "crates/ak-build-info"','path = "../ak-build-info"').replace('[dependencies]\n','[dependencies]\n'+dl+optl,1)+('\n'+bdep if needs else ''))
    for l in ('migrations','proto','schemas','test_fixtures'): os.symlink('../../'+l,c+'/'+l)
    os.symlink('../../../../wit-src',c+'/src/wit')
    if needs: shutil.copy(SRCR+'/backend/build.rs',c+'/build.rs')
for r_,_,fs in os.walk(SRCR+'/backend/src'):
    if '/bin' in r_ or '/wit' in r_: continue
    for f in fs:
        if f.endswith('.rs') or f.startswith('.'): continue
        rel=os.path.relpath(r_,SRCR+'/backend/src')
        for n in names:
            os.makedirs(f'{cdir(n)}/src/{rel}',exist_ok=True); shutil.copy(r_+'/'+f,f'{cdir(n)}/src/{rel}/{f}')
for x in ('main.rs','bin','windows_service.rs','wit'):
    a=SRCR+'/backend/src/'+x
    if os.path.isdir(a): shutil.copytree(a,OUT+'/backend/src/'+x)
    elif os.path.exists(a): shutil.copy(a,OUT+'/backend/src/'+x)
shutil.rmtree(OUT+'/wit-src',ignore_errors=True); shutil.copytree(SRCR+'/backend/src/wit',OUT+'/wit-src')
dl=''.join(f'{PFX}{d} = {{ path = "crates/{d}" }}\n' for d in names if d!='app')
open(OUT+'/backend/Cargo.toml','w').write(ct.replace(feat,featfor('app')).replace('[dependencies]\n','[dependencies]\n'+dl+optl,1))
w=open(SRCR+'/Cargo.toml').read()
open(OUT+'/Cargo.toml','w').write(w.replace('"backend/crates/ak-build-info"]','"backend/crates/ak-build-info", '+', '.join(f'"backend/crates/{d}"' for d in names if d!='app')+']'))
0 and json.dump({(('::'.join(i.mod))+'::'+str(i.name)+'#'+str(i.idx)):lab[i] for i in ALL},open(OUT+'/labels.json','w'))
print('written',{k:round(v/1e6,2) for k,v in stat.items()},'items',len(ALL))

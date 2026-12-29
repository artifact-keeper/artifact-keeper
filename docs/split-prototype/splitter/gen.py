"""python3 gen.py <b|c> <src repo> <out repo copy>: write the split crates (throwaway proof of concept)."""
import sys,os,shutil,json
os.environ['SRC_ROOT']=sys.argv[2]
from graph import *
from labels import *
V,SRCR,OUT=sys.argv[1:4]
PFX='artifact_keeper_backend_'
imp=build()
extra=os.path.join(os.path.dirname(os.path.abspath(__file__)),'extra.txt')
ALL=[i for m in MODS.values() for i in m.items if not i.test and i.kind not in('use','mod','macro_rules!')]
if os.path.exists(extra):
    for l in open(extra):
        l=l.split('#')[0].split()
        if len(l)!=2: continue
        f=lambda q:[i for i in MODS[tuple(q.split('::')[:-1])].byname[q.split('::')[-1]]]
        a=MODS[tuple(l[0].split('::'))].items if tuple(l[0].split('::')) in MODS else f(l[0])
        for x in a: x.deps.update(f(l[1]))
lab,names=LABEL[V](ALL,imp)
sz=collections.Counter()
for i in ALL: sz[lab[i]]+=size(i)
names=[n for n in names if sz[n] or n=='app']; T=sum(sz.values())
direct=collections.defaultdict(set)
for i in ALL:
    for y in nxt(i,imp):
        if y in lab and lab[y]!=lab[i]: direct[lab[i]].add(lab[y])
direct['app']|=set(names)-{'app'}
bad=[(a,b) for a in names for b in direct[a] if names.index(b)>names.index(a)]
assert not bad,bad
clo={}
for n in names:
    s=set()
    for d in direct[n]: s|={d}|clo[d]
    clo[n]=s
for n in names: print('%-14s %5.1f%%  needs %s'%(n,100*sz[n]/T,' '.join(sorted(direct[n]))))
def subtree(pred):
    s=set()
    for p,m in MODS.items():
        if pred(m):
            for k in range(len(p)+1): s.add(p[:k])
    return s
own={n:subtree(lambda m:any(lab.get(i)==n for i in m.items)) for n in names}
macro=subtree(lambda m:any(i.kind=='macro_rules!' and not i.test for i in m.items))
testmod=set()
for p,m in MODS.items():
    for i in m.items:
        if i.kind=='mod' and i.test: testmod.add(p+(i.name.replace('r#',''),))
def live(p): return not any(p[:k] in testmod for k in range(1,len(p)+1))
tree={}
for n in names:
    s=set(own[n])|macro
    for d in clo[n]: s|=own[d]
    if n=='app': s=set(MODS)
    tree[n]={p for p in s if live(p)}
def acc(n,x): return lab.get(x)==n or lab.get(x) in clo[n]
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
    t=re.sub(r'(?m)^(\s*)(static|fn) \$name',r'\1pub \2 $name',t); return t
def acc(n,x): return lab.get(x)==n or lab.get(x) in clo[n]
def uses(m,it,n):
    raw=it.clean; attr=it.text[:len(it.text)-len(it.clean)]
    attr='\n'.join(l for l in attr.split('\n') if l.strip().startswith('#')); v=VISRE.match(raw)
    body=re.sub(r'^'+VIS+r'use\s+','',raw).rstrip(';').strip(); out=[]
    pre='::' if body.startswith('::') else ''
    for p,nm in expand_use(body):
        r=resolve(m.path,list(p)) if p else None; vv='pub ' if v else ''
        if r and r[0]=='item':
            if r[1][0].kind=='macro_rules!': vv='pub(crate) ' if v else ''
            elif not any(acc(n,x) for x in r[1]): continue
        if r and r[0]=='mod' and r[1] not in tree[n]: continue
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
    for it in m.items:
        if it.test: continue
        if it.kind=='use':
            if here or it.clean.startswith('pub'): o.append(uses(m,it,n))
        elif it.kind=='mod':
            nm=it.name.replace('r#',''); q=p+(nm,)
            if q not in tree[n]: continue
            a='#[macro_use]\n' if 'macro_use' in it.text else ''
            write(n,q); o.append(f'{a}pub mod {it.name};')
        elif it.kind=='macro_rules!': o.append(vis_macro(it.text))
        elif lab[it]==n: o.append(pubify(it))
    return '\n\n'.join(x for x in o if x.strip())+'\n'
def cdir(n): return OUT+'/backend' if n=='app' else f'{OUT}/backend/crates/{n}'
stat={}
def write(n,p):
    f=cdir(n)+'/src/'+('/'.join(p) if p else 'lib')+'.rs'
    os.makedirs(os.path.dirname(f),exist_ok=True)
    s=render(n,p); stat[n]=stat.get(n,0)+len(s); open(f,'w').write(s)
ct=open(SRCR+'/backend/Cargo.toml').read()
feat=ct[ct.index('[features]'):ct.index('[dependencies]')]
deps=ct[ct.index('[dependencies]'):ct.index('[build-dependencies]')]
rest=ct[ct.index('[build-dependencies]'):]
bdep=rest[:rest.index('[dev-dependencies]')]
shutil.rmtree(OUT+'/backend/src'); 
for n in names:
    if n!='app': shutil.rmtree(cdir(n),ignore_errors=True)
for n in names:
    os.makedirs(cdir(n)+'/src',exist_ok=True); write(n,())
    if n=='app': continue
    c=cdir(n)
    dl=''.join(f'{PFX}{d} = {{ path = "../{d}" }}\n' for d in names if d in clo[n])
    needs='env!("OUT_DIR")' in ''.join(open(os.path.join(r,f)).read() for r,_,fs in os.walk(c+'/src') for f in fs)
    open(c+'/Cargo.toml','w').write(f'[package]\nname = "{PFX}{n}"\nversion.workspace = true\nedition.workspace = true\nlicense.workspace = true\n'+('' if needs else 'autobenches = false\n')+f'\n[lib]\ndoctest = false\n\n{feat}\n'+deps.replace('path = "crates/ak-build-info"','path = "../ak-build-info"').replace('[dependencies]\n','[dependencies]\n'+dl,1)+('\n'+bdep if needs else ''))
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
open(OUT+'/backend/Cargo.toml','w').write(ct.replace('[dependencies]\n','[dependencies]\n'+dl,1))
w=open(SRCR+'/Cargo.toml').read()
open(OUT+'/Cargo.toml','w').write(w.replace('"backend/crates/ak-build-info"]','"backend/crates/ak-build-info", '+', '.join(f'"backend/crates/{d}"' for d in names if d!='app')+']'))
json.dump({(('::'.join(i.mod))+'::'+str(i.name)+'#'+str(i.idx)):lab[i] for i in ALL},open(OUT+'/labels.json','w'))
print('written',{k:round(v/1e6,2) for k,v in stat.items()},'items',len(ALL))

# for each real commit: which files of each layout hold the lines it added
import subprocess,collections,os,json,re
S=os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
g=lambda *a:subprocess.run(['git','-C',S+'/split',*a],capture_output=True,text=True,check=True).stdout
trees={'a':S+'/split','p2x':S+'/outt/p2x','sx':S+'/outt/sx'}
idx={}; size={}
for v,r in trees.items():
    d=collections.defaultdict(set)
    for p,ds,fs in os.walk(r+'/backend'):
        ds[:]=[x for x in ds if x not in('target','.git')]
        for f in fs:
            if f.endswith('.rs'):
                q=os.path.join(p,f); rel=os.path.relpath(q,r); t=open(q,errors='replace').read(); size[v,rel]=len(t)
                for l in t.split('\n'):
                    l=l.strip()
                    if len(l)>=25: d[l].add(rel)
    idx[v]=d
def crate(p):
    m=re.match(r'backend/crates/([^/]+)/',p); return m[1] if m else 'app'
out=[]
for c in g('log','--first-parent','--format=%h','647fa0eab','-60').split():
    files=[f for f in g('diff','--name-only','--diff-filter=AM',c+'^',c,'--','backend/src').split() if f.endswith('.rs')]
    if not files: continue
    e={'commit':c,'nfiles':len(files),'files':{}}; miss=0; tot=0
    for v in trees:
        s=set()
        for f in files:
            ls=[l[1:].strip() for l in g('diff','-U0',c+'^',c,'--',f).split('\n') if l.startswith('+') and not l.startswith('+++')]
            ls=[l for l in ls if len(l)>=25]
            stem=f[len('backend/src/'):-3]
            hit=set()
            for l in ls:
                h=[x for x in idx[v].get(l,()) if ('src/'+stem+'.rs') in x or ('src/'+stem+'/') in x or x==f]
                if len(h)==1: hit.add(h[0])
            if not hit:
                h=[x for (w,x) in size if w==v and x.endswith('src/'+stem+'.rs')]
                if h: hit={max(h,key=lambda x:size[v,x])}
                else: miss+=1
            s|=hit
        e['files'][v]=sorted(s)
    e['miss']=miss; out.append(e)
    if len(out)==20: break
for e in out: print(e['commit'],e['nfiles'],'miss',e['miss'],*[f"{v}:{len(e['files'][v])}f/{len({crate(x) for x in e['files'][v]})}c" for v in trees], sorted({crate(x) for x in e['files']['p2x']}))
json.dump(out,open(S+'/replay/map.json','w'))
for v in trees:
    with open(f'{S}/replay/{v}.txt','w') as f:
        for i,e in enumerate(out): f.write(f"{i+1} {e['commit']} {' '.join(e['files'][v])}\n")

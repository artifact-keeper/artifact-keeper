from graph import *; from labels import *
def prepare(V):
    imp=build()
    A=[i for m in MODS.values() for i in m.items if i.kind not in('use','mod','macro_rules!')]
    P=[i for i in A if not i.test]; prod=set(P)
    # impls written only for tests do not pull their type's prod users
    Pi={k:[x for x in v if not x.test] for k,v in imp.items()}
    hooks=set(); w=[y for i in P for y in i.deps if y.test]
    while w:
        x=w.pop()
        if x in hooks: continue
        hooks.add(x); w+=[y for y in nxt(x,imp) if y.test and y not in hooks]
    base=P+list(hooks); bs=set(base)
    lab,names=LABEL[V](base,{k:[x for x in v if x in bs] for k,v in imp.items() if k in bs})
    d=collections.defaultdict(set)
    for i in base:
        for y in nxt(i,{k:[x for x in v if x in bs] for k,v in imp.items() if k in bs}):
            if y in lab and lab[y]!=lab[i]: d[lab[i]].add(lab[y])
    d['app']|=set(names)-{'app'}; clo={}
    for n in names:
        s=set()
        for x in d[n]: s|={x}|clo[x]
        clo[n]=s
    Q=[i for i in A if i.test and i not in hooks]; qs=set(Q); need={}
    users=collections.defaultdict(set)
    for i in Q:
        need[i]={lab[y] for y in i.deps if y in lab}|({lab[i.selfty]} if i.selfty in lab else set())
        for y in nxt(i,imp):
            if y in qs: users[y].add(i)
    # tests and their helpers stay in the crate of the file they belong to
    hm=collections.defaultdict(collections.Counter); fl=lambda i: i.mod and MODS[i.mod].file.split('#')[0]
    for i in P: hm[fl(i)][lab[i]]+=size(i)
    for i in Q:
        if hm.get(fl(i)) and not(i.selfty in lab and i.selfty not in qs): need[i]=need[i]|{hm[fl(i)].most_common(1)[0][0]}
    w=list(Q)
    while w:
        x=w.pop()
        for u in users[x]:
            if not need[x]<=need[u]: need[u]|=need[x]; w.append(u)
    conf=[]
    for i in Q:
        c=[n for n in names if need[i]<=clo[n]|{n}]; lab[i]=c[0]
        if i.selfty in lab and i.selfty not in qs and lab[i.selfty]!=lab[i]: conf.append((cat(i.mod),i.clean[:70],lab[i.selfty],lab[i]))
    return imp,A,P,hooks,Q,lab,names,clo,d,conf
if __name__=='__main__':
    import sys
    imp,A,P,hooks,Q,lab,names,clo,d,conf=prepare(sys.argv[1])
    for t,L in (('prod',P),('hooks',hooks),('tests',Q)):
        sz=collections.Counter()
        for i in L: sz[lab[i]]+=size(i)
        T=sum(sz.values()); print(sys.argv[1],t,'%.2f MB'%(T/1e6),' '.join('%s %.1f%%'%(n,100*sz[n]/T) for n in names if sz[n]))
    print('conflicts',len(conf),conf[:10])

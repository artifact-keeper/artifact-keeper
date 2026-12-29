import os; os.environ.setdefault('SRC_ROOT','work/split')
import sys
from graph import *; from labels import *
imp=build()
A=[i for m in MODS.values() for i in m.items if i.kind not in('use','mod','macro_rules!')]
P=[i for i in A if not i.test]; Q=[i for i in A if i.test]
Pi={k:[x for x in v if not x.test] for k,v in imp.items()}
leak=[(i.mod,i.name,y.mod,y.name) for i in P for y in i.deps if y.test]; print('prod->test refs',len(leak),leak[:8])
for i in P: i.deps={y for y in i.deps if not y.test}
for V,f in (('b',label_b),('c',label_c)):
    lab,names=f(P,Pi)
    d=collections.defaultdict(set)
    for i in P:
        for y in nxt(i,Pi):
            if lab[y]!=lab[i]: d[lab[i]].add(lab[y])
    d['app']|=set(names)-{'app'}; clo={}
    for n in names:
        s=set()
        for x in d[n]: s|={x}|clo[x]
        clo[n]=s
    need=collections.defaultdict(set)   # test item -> set of crates reachable
    for i in Q: need[i]={lab[y] for y in i.deps if not y.test}|({lab[i.selfty]} if i.selfty and not i.selfty.test else set())
    users=collections.defaultdict(set)
    for i in Q:
        for y in nxt(i,{k:[x for x in v if x.test] for k,v in imp.items() if k.test}):
            if y.test: users[y].add(i)
    w=list(Q)
    while w:
        x=w.pop()
        for u in users[x]:
            if not need[x]<=need[u]: need[u]|=need[x]; w.append(u)
    sz=collections.Counter(); 
    for i in Q:
        c=[n for n in names if need[i]<=clo[n]|{n}]; sz[c[0]]+=size(i)
    T=sum(sz.values()); print(V,'test code MB',T/1e6,{k:'%.1f%%'%(100*v/T) for k,v in sz.most_common()})

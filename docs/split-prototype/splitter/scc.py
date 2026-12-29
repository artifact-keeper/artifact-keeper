from graph import *
imp=build()
its=[i for m in MODS.values() for i in m.items if not i.test and i.kind not in('use','mod')]
T=sum(map(size,its))
# condense: impls fused with self type
def nxt(i): return set(i.deps)|set(imp.get(i,()))|({i.selfty} if i.selfty else set())
idx={};low={};st=[];on=set();C=[];comp={}
def dfs(v):
    idx[v]=low[v]=len(idx);st.append(v);on.add(v)
    for w in nxt(v):
        if w not in idx: dfs(w);low[v]=min(low[v],low[w])
        elif w in on: low[v]=min(low[v],idx[w])
    if low[v]==idx[v]:
        c=[]
        while 1:
            w=st.pop();on.discard(w);c.append(w);comp[w]=len(C)
            if w is v:break
        C.append(c)
import threading; threading.stack_size(512*1024*1024)
def run():
    for i in its:
        if i not in idx: dfs(i)
    o=sorted(C,key=lambda c:-sum(map(size,c)))
    for c in o[:12]:
        print(len(c),'items %.1f%%'%(100*sum(map(size,c))/T),collections.Counter(cat(i.mod) for i in c).most_common(6))
t=threading.Thread(target=run);t.start();t.join()

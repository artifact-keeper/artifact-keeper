from graph import *
imp=build()
its=[i for m in MODS.values() for i in m.items if not i.test and i.kind not in('use','mod')]
T=sum(map(size,its)); print('mods',len(MODS),'items',len(its),'MB',T/1e6, 'unknown kinds',collections.Counter(i.kind for i in its))
def nxt(i): return set(i.deps)|set(imp.get(i,()))
def closure(seed,stop=lambda i:False):
    seen=set(seed);st=list(seed)
    while st:
        x=st.pop()
        for y in nxt(x):
            if y not in seen and not stop(y): seen.add(y);st.append(y)
    return seen
up=lambda i: cat(i.mod)[:2] in('h:','mw','ap','gr')
low=[i for i in its if not up(i) and cat(i.mod) not in('cli','testing','ci_test_surface','root','grpc')]
c=closure(low); d=[i for i in c if up(i)]
print('naive closure of services+core pulls %.2f MB of api, %d items'%(sum(map(size,d))/1e6,len(d)))
# per service: api bytes dragged by its own direct items, not through other services
rows=[]
bys=collections.defaultdict(list)
for i in its: bys[cat(i.mod)].append(i)
for u,l in bys.items():
    if up(l[0]): continue
    direct=set(y for x in l for y in nxt(x) if up(y))
    cl=closure(direct,stop=lambda i: not up(i)) if direct else set()
    rows.append((sum(size(x) for x in cl if up(x)),u,len(direct),sum(map(size,l))))
rows.sort(reverse=True)
for r in rows[:45]: print(r)

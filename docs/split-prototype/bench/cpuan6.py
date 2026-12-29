import collections,statistics as st,math,sys
D=collections.defaultdict(dict)
for l in open(sys.argv[1]):
    p=l.strip().split(',')
    if len(p)==6 and p[0].isdigit(): D[p[2],p[1]][int(p[0])]=(float(p[3])+float(p[4]),float(p[3]),int(p[5]))
print('bad',sum(x[2] for d in D.values() for x in d.values()))
V=sorted({k[1] for k in D}); allr=collections.defaultdict(lambda:collections.defaultdict(list))
for c in ('remote-first','remote-cached','download','npm','repolist','listing','health'):
    for v in V:
        d=D[c,v]; o=[]
        for ix in (0,1):
            R=[]
            for r in d:
                b=[D[c,w][r][ix] for w in ('a','a2') if r in D[c,w] and (v not in('a','a2') or w!=v)]
                if b: x=math.log(d[r][ix]/st.mean(b)); R.append(x); (ix==0 and c!='health') and allr[v][r].append(x)
            m=st.mean(R); se=st.stdev(R)/len(R)**.5; o.append(f'{100*m:+.1f}% +-{220*se:.1f} med {100*st.median(R):+.1f}')
        print(f'{c:9}{v:4}{len(d):3} median {st.median(x[0] for x in d.values()):.0f}us  total {o[0]} | user {o[1]}')
for v in V:
    R=[st.mean(x) for x in allr[v].values()]; print('4 cases together',v,f'{100*st.mean(R):+.1f}% +-{220*st.stdev(R)/len(R)**.5:.1f} med {100*st.median(R):+.1f}')

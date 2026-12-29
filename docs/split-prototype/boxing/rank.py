import subprocess,re,collections,sys
o=subprocess.run(['nm','-S','--defined-only','-C',sys.argv[1]],capture_output=True,text=True).stdout
F=collections.defaultdict(list)
for l in o.split('\n'):
    p=l.split(' ',3)
    if len(p)==4 and p[2] in 'tTwW': F[re.sub(r'(\.llvm\.\d+)?(::h[0-9a-f]{16})?(\.llvm\.\d+)?$','',p[3])].append(int(p[1],16))
R=collections.Counter(); N={}
for d,v in F.items():
    m=re.match(r'<?artifact_keeper_backend_(\w+?)::(.*?)::\{closure#0\}',d)
    if m and len(v)>1: R[m[1]+'::'+m[2]]+=sum(v)-max(v); N[m[1]+'::'+m[2]]=max(N.get(m[1]+'::'+m[2],0),len(v))
T=sum(R.values()); print('repeated own async bodies %.1f MB in %d functions'%(T/1e6,len(R)))
c=0
for i,(k,w) in enumerate(R.most_common(),1):
    c+=w
    if i<=int(sys.argv[2]) : print('%6.2f MB x%d %s'%(w/1e6,N[k],k[:120]))
    if i in(25,50,100,150,200,300,400,600,800): print('--- top',i,'= %.0f%%'%(100*c/T))

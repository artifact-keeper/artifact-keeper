# boxer.py <in tree> <out tree> <exclude file>: async fns that another crate calls return a boxed future, so their body is compiled once, in their home crate
import sys,re,os,shutil,glob,collections
I,O,X=sys.argv[1:4]
shutil.rmtree(O,ignore_errors=True); shutil.copytree(I,O,symlinks=True)
ex=set(open(X).read().split('\n')) if os.path.exists(X) else set()
src=collections.defaultdict(dict)
for f in glob.glob(O+'/backend/crates/*/src/**/*.rs',recursive=True)+glob.glob(O+'/backend/src/**/*.rs',recursive=True):
    m=re.match(re.escape(O)+r'/backend/(?:crates/([^/]+)/)?src/(.*)',f); c=m.group(1) or 'app'
    if c!='ak-build-info': src[c][m.group(2)]=(f,open(f).read())
words={c:collections.Counter(w for f,t in fs.values() for w in re.findall(r'\w+',re.sub(r'(?m)^\s*//.*$|^pub use .*$','',t))) for c,fs in src.items()}
n=sk=0; done=[]
def balanced(t,i,o,c):
    d=0
    while True:
        if t[i]==o: d+=1
        elif t[i]==c:
            d-=1
            if d==0: return i
        i+=1
for c,fs in src.items():
    if c=='app': continue
    hit=False
    for rel,(f,t) in fs.items():
        out=[];last=0
        for m in re.finditer(r'(?m)^([ \t]*)pub async fn (\w+)(<|\()',t):
            name=m.group(2); key=f'{c}/{rel}:{name}'
            if not any(name in w for k,w in words.items() if k!=c): continue
            pre=t[:m.start()].rstrip().split('\n')[-6:]; at=[]
            for l in reversed(pre):
                if re.match(r'\s*(#\[|//|\)\]|\]$)',l): at.append(l)
                else: break
            if any(re.search(r'#\[.*\btest\b',l) for l in at) or re.search(r'(^|[/_])tests?([/_.]|$)',rel): continue
            if m.group(3)=='<' or key in ex: sk+=1; continue
            e=balanced(t,m.end()-1,'(',')'); b=t.index('{',e)
            sig=t[m.end():b]
            if re.search(r'\bimpl\b|\bdyn Fn|\bwhere\b',sig): sk+=1; continue
            out.append(t[last:m.start()]+m.group(1)+'#[::async_recursion::async_recursion]\n'); last=m.start(); n+=1; done.append(key)
        if out: open(f,'w').write(''.join(out)+t[last:]); hit=True
    if hit:
        p=f'{O}/backend/crates/{c}/Cargo.toml'; s=open(p).read(); assert '\n[dependencies]\n' in s; open(p,'w').write(s.replace('\n[dependencies]\n','\n[dependencies]\nasync-recursion = "1.1.1"\n',1))
open(O+'/../boxed-'+os.path.basename(O)+'.txt','w').write('\n'.join(done))
print('boxed',n,'left as is',sk)

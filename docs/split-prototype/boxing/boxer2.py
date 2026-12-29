# boxer2.py <in tree> <out tree> <rank file> <count> [exclude file]: box only the big, often repeated functions that are not on the everyday request path
import sys,re,os,shutil,glob
I,O,R,N=sys.argv[1:5]; N=int(N); ex=set(open(sys.argv[5]).read().split('\n')) if len(sys.argv)>5 and os.path.exists(sys.argv[5]) else set()
HOT=re.compile(r'''auth_service|::auth::|permission|repository_service::(?!.*quota)|proxy_helpers::(fetch_virtual|try_authorize|open_local|local_|resolve_members|proxy_cache_row|decide_proxy|cache_scan_gate|member_cache|try_proxy_cache|record_|enforce_age|virtual_member|try_remote)|upstream_filter|upstream_mode|repo_identity_by_key|CacheStore|load_cache_metadata|revalidate_verdict|try_streaming_cache_hit|stored_verdict_for|fresh_cache_redirect|open_cached_stream|proxy_metadata_lru|origin_policy|effective_|resolve_cache_ceiling|lookup_verdict|find_cached_entry|quarantine_service|policy_service|age_gate|audit|proxy_catalog|repositories::(download|Generic)|label_denial|mcp_virtual_serve|read_cached_with''')
L=[]
for l in open(R):
    m=re.match(r'\s*([\d.]+) MB x(\d+) (\w+?)::(.*)$',l)
    if m: L.append((float(m[1]),m[3],m[4]))
L=L[:N]+[(0,'proxy','services::scanner_service::ScannerService>::'+f) for f in ('scan_artifact_with_prepared','scan_artifact_with_options','rescan_artifact_graded_since')]; shutil.rmtree(O,ignore_errors=True); shutil.copytree(I,O,symlinks=True)
done=[];hot=[];skip=[];crates=set()
def bal(t,i):
    d=0
    while True:
        d+= (t[i]=='(')-(t[i]==')')
        if d==0: return i
        i+=1
for mb,c,p in L:
    if HOT.search(p): hot.append((mb,c,p)); continue
    if ' as ' in p or '::<' in p: skip.append((mb,c,p,'generic/trait')); continue
    fn=p.split('::')[-1]; mod=[x for x in p.split('::')[:-1] if not x.endswith('>')]; b='/'.join(mod)
    fs=[]
    for k in [c]+sorted(os.listdir(O+'/backend/crates')):
        r=f'{O}/backend/crates/{k}/src/{b}'; fs=[f for f in glob.glob(r+'.rs')+glob.glob(r+'/**/*.rs',recursive=True) if not re.search(r'(^|[/_])tests?([/_.]|$)',f[len(O):]) and re.search(rf'(?m)^[ \t]*(pub(\([^)]*\))? )?async fn {fn}\(',open(f).read())]
        if fs: break
    if not fs: skip.append((mb,c,p,'not found')); continue
    f=fs[0]; t=open(f).read(); key=f"{k}/{f.split('/src/',1)[1]}:{fn}"
    if key in ex: skip.append((mb,c,p,'excluded')); continue
    m=re.search(rf'(?m)^([ \t]*)(pub(\([^)]*\))? )?async fn {fn}\(',t); e=bal(t,m.end()-1); sig=t[m.end():t.index('{',e)]
    if re.search(r'\bimpl\b|\bdyn Fn|\bwhere\b',sig): skip.append((mb,c,p,'impl arg')); continue
    if 'async_recursion' in t[max(0,m.start()-60):m.start()]: continue
    open(f,'w').write(t[:m.start()]+m[1]+'#[::async_recursion::async_recursion]\n'+t[m.start():]); done.append((mb,key)); crates.add(k)
for c in crates:
    p=f'{O}/backend/crates/{c}/Cargo.toml'; s=open(p).read(); assert '\n[dependencies]\n' in s; open(p,'w').write(s.replace('\n[dependencies]\n','\n[dependencies]\nasync-recursion = "1.1.1"\n',1))
w=lambda x:sum(a[0] for a in x)
print('boxed %d (%.1f MB), kept as is because everyday path %d (%.1f), other %d (%.1f)'%(len(done),w(done),len(hot),w(hot),len(skip),w(skip)))
for s in skip: print('  skip',*s)
open(O+'/../boxed-'+os.path.basename(O)+'.txt','w').write('\n'.join(k for _,k in done))

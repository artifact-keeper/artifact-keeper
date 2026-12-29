from graph import *
imp=build()
its=[i for m in MODS.values() for i in m.items if not i.test and i.kind not in('use','mod')]
T=sum(map(size,its))
def nxt(i): return set(i.deps)|set(imp.get(i,()))|({i.selfty} if i.selfty else set())
UP=('services','mcp_resolver')
def layer(i):
    c=cat(i.mod)
    if c in('cli','testing','ci_test_surface','grpc'): return 3
    if c in('api:routes','api:openapi','api:serve'): return 3
    if c=='s:mcp_resolver': return 2
    if c[:2] in('h:','mw') or c.startswith('api:'): return 2
    if c.startswith('s:'): return 1
    if c=='root': return 0
    return 0
SF=[('scan',r'scan|sbom|grype|incus|openscap|trivy|quarantine|vuln|finding|advisor|dependency_track|cpe|package_anal|pypi_anal|model_file|quality|metadata_check|helm_lint|policy|spdx|kev|epss|component'),
 ('proxy',r'^proxy|upstream|age_gate|curation|conda|npm|egress|ssrf|cache|rpm|debian|maven|index|version_order|pub|cran|cargo'),
 ('identity',r'auth|ldap|saml|oidc|sso|totp|token|user|role|permission|group|password|guest|session|device|account|email|smtp|notif|webhook|audit|project|encrypt|signing|crypto|scim'),
 ('ops',r'')]
HF=[('oci',r'^oci|^image|^incus|^docker'),('conda',r'^conda'),('jsjvm',r'^npm|^maven|^jvm|^gradle|^sbt|^ivy|^cocoa|^swift|^vscode|^jetbrains|^openvsx'),
 ('langs',r'^pypi|^nuget|^cargo|^composer|^rubygems|^gem|^hex|^pub|^cran|^go|^conan|^hugging|^mlmodel|^ansible|^puppet|^chef|^protobuf|^terraform|^helm|^lfs|^git|^bazel'),
 ('ospkg',r'^debian|^rpm|^alpine|^pacman|^zypper|^opkg|^generic|^vagrant|^p2|^rpm|^upload|^artifact|^download|^browse|^tree|^search|^package'),
 ('admin',r'')]
def fam(i):
    c=cat(i.mod); l=layer(i); n=c.split(':')[-1]
    if l==1: return 1,next(f for f,r in SF if re.search(r,n))
    if l==2:
        if c[:2]!='h:' or n=='mod': 
            return 2,('admin' if c=='s:mcp_resolver' else 'core')
        return 2,next(f for f,r in HF if re.search(r,n))
    return l,'x'
# demote: item's layer = min(own layer, layer of any user)
lay={i:layer(i) for i in its}
S1=lambda f:[i for i in its if f(i)]
work=list(its)
while work:
    x=work.pop()
    for y in nxt(x):
        if lay.get(y,9)>lay[x] : 
            if y in lay: lay[y]=lay[x]; work.append(y)
        # macros fine
moved=collections.Counter()
for i in its:
    if lay[i]<layer(i): moved[(layer(i),lay[i])]+=size(i)
print('moved down (bytes):',dict(moved)); 
for l in range(4): print('B layer',l,'%.1f%%'%(100*sum(size(i) for i in its if lay[i]==l)/T))
# families: reach sets
users=collections.defaultdict(set)
home={}
for i in its:
    l,f=fam(i); home[i]=f if l==lay[i] else None
for l in(1,2):
    here=[i for i in its if lay[i]==l]
    reach={i:({home[i]} if home[i] and home[i]!='core' else ({'core'} if home[i]=='core' else set())) for i in here}
    ch=True; w=list(here)
    hs=set(here)
    while w:
        x=w.pop()
        for y in nxt(x):
            if y in hs and not reach[x]<=reach[y]:
                reach[y]|=reach[x]; w.append(y)
    cnt=collections.Counter(); why=collections.Counter()
    for i in here:
        r=reach[i]; k=next(iter(r)) if len(r)==1 else 'shared' ; k='shared' if k=='core' else k
        cnt[k]+=size(i)
        if k=='shared': why[cat(i.mod)]+=size(i)
    print('C layer',l,{k:'%.1f%%'%(100*v/T) for k,v in cnt.most_common()}); print('   shared from',[(k,'%.1f'%(100*v/T)) for k,v in why.most_common(16)])

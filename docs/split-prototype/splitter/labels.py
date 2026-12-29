"""crate labels for the variants. An item sits in the lowest crate any of its users needs."""
from graph import *
SVC_FAM=[('scan',r'scan|sbom|grype|incus|openscap|trivy|quarantine|vuln|finding|advisor|dependency_track|cpe|package_anal|pypi_anal|model_file|quality|metadata_check|helm_lint|spdx|kev|epss|component'),
 ('identity',r'auth|ldap|saml|oidc|sso|totp|token|user|role|permission|group|password|guest|session|device|account|email|smtp|notif|webhook|audit|project|encrypt|signing|crypto|scim'),
 ('proxy',r'^proxy|upstream|age_gate|curation|conda|npm|egress|ssrf|cache|rpm|debian|maven|index|version_order|pub|cran|cargo'),
 ('ops',r'')]
WEB_FAM=[('oci',r'^oci|^image|^incus|^docker'),('conda',r'^conda'),('js_jvm',r'^npm|^maven|^jvm|^gradle|^sbt|^ivy|^cocoa|^swift|^vscode|^jetbrains|^openvsx'),
 ('langs',r'^pypi|^nuget|^cargo|^composer|^rubygems|^gem|^hex|^pub$|^cran|^go|^conan|^hugging|^mlmodel|^ansible|^puppet|^chef|^protobuf|^terraform|^helm|^lfs|^git|^bazel'),
 ('os_pkg',r'^debian|^rpm|^alpine|^pacman|^zypper|^opkg|^generic|^vagrant|^p2|^upload|^artifact|^download|^browse|^tree|^search|^package'),
 ('admin',r'')]
APPMODS={'cli','grpc','testing','ci_test_surface','api:routes','api:openapi','api:serve','api:route_inventory'}
def layer(i):
    c=cat(i.mod)
    if c in APPMODS: return 3
    if c=='s:mcp_resolver': return 3
    if c[:2] in('h:','mw') or c.startswith('api:'): return 2
    if c.startswith('s:'): return 1
    return 0
def nxt(i,imp): return set(i.deps)|set(imp.get(i,()))|({i.selfty} if i.selfty else set())
def lower(its,imp):
    lay={i:layer(i) for i in its}; w=list(its)
    while w:
        x=w.pop()
        for y in nxt(x,imp):
            if y in lay and lay[y]>lay[x]: lay[y]=lay[x]; w.append(y)
    return lay
LN=['core','services','web','app']
def label_b(its,imp):
    lay=lower(its,imp); return {i:LN[lay[i]] for i in its},LN
def reach(here,home,imp):
    hs=set(here); r={i:({home(i)} if home(i) else set()) for i in here}; w=list(here)
    while w:
        x=w.pop()
        for y in nxt(x,imp):
            if y in hs and not r[x]<=r[y]: r[y]|=r[x]; w.append(y)
    return r
def label_c(its,imp):
    lay=lower(its,imp); out={}
    n=lambda i: cat(i.mod).split(':')[-1]
    fam=lambda i,F: next(f for f,rx in F if re.search(rx,n(i)))
    for i in its:
        if lay[i]==0: out[i]='core'
        if lay[i]==3: out[i]='app'
    # services: several users' families -> the shared stack, cut by rank
    h1=[i for i in its if lay[i]==1]; own=lambda i: layer(i)==1
    r=reach(h1,lambda i: 'svc_'+fam(i,SVC_FAM) if own(i) else None,imp)
    order=['identity','proxy','scan','ops']
    sh=[i for i in h1 if len(r[i])>1]
    for i in h1:
        if len(r[i])<=1: out[i]=next(iter(r[i])) if r[i] else 'svc_base'
    # shared stack in 3 ranks: identity-ish base, proxy, scan
    rk={i:({'identity':0,'proxy':1,'scan':2,'ops':1}[fam(i,SVC_FAM)] if own(i) else 1) for i in sh}; w=list(sh)
    while w:
        x=w.pop()
        for y in nxt(x,imp):
            if y in rk and rk[y]>rk[x]: rk[y]=rk[x]; w.append(y)
    for i in sh: out[i]=['svc_base','svc_base2','svc_base3'][rk[i]]
    # items nobody above needs but reached by nothing: ok
    h2=[i for i in its if lay[i]==2]
    def hw(i):
        c=cat(i.mod)
        if layer(i)!=2: return None
        if c[:2]!='h:' or c=='h:mod': return 'web_base'
        return 'web_'+fam(i,WEB_FAM)
    r=reach(h2,hw,imp)
    for i in h2: out[i]=next(iter(r[i])) if len(r[i])==1 else 'web_base'
    names=['core','svc_base','svc_base2','svc_base3','svc_identity','svc_proxy','svc_scan','svc_ops','web_base','web_oci','web_conda','web_js_jvm','web_langs','web_os_pkg','web_admin','app']
    return out,names

# --- balanced layout S: 11 crates -------------------------------------------------
_SA=[('scan',r'scan|sbom|grype|incus|openscap|trivy|quarantine|vuln|finding|advisor|dependency_track|cpe|package_anal|pypi_anal|model_file|quality|metadata_check|helm_lint|spdx|kev|epss|component'),
 ('ident',r'auth|ldap|saml|oidc|sso|totp|token|user|role|permission|group|password|guest|session|device|account|email|smtp|notif|audit|project|encrypt|signing|crypto|scim'),
 ('proxy',r'^proxy|upstream|age_gate|egress|ssrf|http_client|circuit|cache|env_proxy'),('svc',r'')]
_APP={'cli','grpc','ci_test_surface','api:routes','api:openapi','api:serve','api:route_inventory','s:mcp_resolver','migration_repair','migration_compat','migration_safety'}
S_ORDER=['core','fmtlib','ident','proxy','scan','svc','web_base','web_pk1','web_pk2','web_admin','app']
def area_s(i):
    c=cat(i.mod); n=c.split(':')[-1]
    if c in _APP or '::'.join(i.mod).startswith(('storage::s3','storage::gcs','storage::azure','storage::filesystem','storage::registry')): return 'app'
    if c=='formats': return 'fmtlib'
    if c.startswith('s:'): return next(a for a,r in _SA if re.search(r,n))
    if c.startswith('h:') and n!='mod': return {'web_langs':'web_pk2','web_admin':'web_admin'}.get('web_'+next(f for f,r in WEB_FAM if re.search(r,n)),'web_pk1')
    if c[:2] in('h:','mw') or c.startswith('api:'): return 'web_base'
    return 'core'
def label_s(its,imp):
    s=set(its); m={i:frozenset([area_s(i)]) for i in its}; w=list(its); rk={a:k for k,a in enumerate(S_ORDER)}
    while w:
        x=w.pop()
        for y in nxt(x,imp):
            if y in s and not m[x]<=m[y]: m[y]=m[y]|m[x]; w.append(y)
    W={'web_pk1','web_pk2','web_admin'}
    return {i:min(m[i]|({'web_base'} if len(m[i]&W)>1 else set()),key=rk.get) for i in its},list(S_ORDER)
LABEL={'b':label_b,'c':label_c,'s':label_s}

# --- layout P: one crate per package format ----------------------------------------
PKG={'npm':r'^npm','maven':r'^maven|^jvm|^gradle|^sbt|^ivy','oci':r'^oci','incus':r'^incus','conda':r'^conda','cocoapods':r'^cocoa','swift':r'^swift','vscode':r'^vscode|^openvsx','jetbrains':r'^jetbrains','pypi':r'^pypi','nuget':r'^nuget|^choco|^powershell','cargo':r'^cargo','composer':r'^composer','rubygems':r'^rubygems|^gem','hex':r'^hex','pub':r'^pub$|^pub_reg','cran':r'^cran','go':r'^goproxy|^go$','conan':r'^conan','huggingface':r'^hugging|^mlmodel','ansible':r'^ansible','puppet':r'^puppet','chef':r'^chef','protobuf':r'^protobuf','terraform':r'^terraform','helm':r'^helm','gitlfs':r'^gitlfs|^lfs','debian':r'^debian','rpm':r'^rpm','alpine':r'^alpine','pacman':r'^pacman','mcp':r'^mcp','bazel':r'^bazel','agent_plugins':r'^agent_pl'}
# P2: tiny formats grouped under a name people know
P2={'cocoapods':'apple','swift':'apple','jetbrains':'editors','vscode':'editors','ansible':'infra','puppet':'infra','chef':'infra','terraform':'infra','helm':'infra','alpine':'os','pacman':'os','debian':'os','rpm':'os','cran':'langs','hex':'langs','pub':'langs','rubygems':'langs','composer':'langs','conan':'langs','go':'langs','cargo':'langs','oci':'containers','incus':'containers','huggingface':'blobs','gitlfs':'blobs','bazel':'blobs','protobuf':'langs','agent_plugins':'mcp'}
ADM=[('repositories',r'^repositor|^repo_|^artifact|^tree|^search|^upload|^package|^promotion|^bundle|^transfer|^trash|^builds|^download|^storage|^virtual|^migration|^lifecycle|^peer|^sync|^remote_inst|^approval|^environments'),
     ('security',r'^security|^sbom|^quality|^curation|^quarantine|^admin_security|^age_gate|^signing|^image_builds|^attest|^dependency|^package_analysis')]
def _pk(c,merge):
    f=next((f for f,r in PKG.items() if re.search(r,c)),None)
    return f and 'pkg_'+merge.get(f,f)
def label_pkg(its,imp,merge={},adm=False):
    def ar(i):
        c=cat(i.mod)
        if c.startswith('h:') and c!='h:mod':
            p=_pk(c[2:],merge)
            if p: return p
            if adm:
                for n,r in ADM:
                    if re.search(r,c[2:]): return 'web_'+n
            return 'web_admin'
        a=area_s(i); return a
    s=set(its); own={i:ar(i) for i in its}; ps=sorted({a for a in own.values() if a.startswith('pkg_')})
    W=set(ps)|{'web_admin','web_repositories','web_security'}
    order=['core','fmtlib','ident','proxy','scan','svc','web_base',*ps,'web_security','web_repositories','web_admin','app']; rk={a:k for k,a in enumerate(order)}
    m={i:frozenset([own[i]]) for i in its}; w=list(its)
    while w:
        x=w.pop()
        for y in nxt(x,imp):
            if y in s and not m[x]<=m[y]: m[y]=m[y]|m[x]; w.append(y)
    return {i:min(m[i]|({'web_base'} if len(m[i]&W)>1 else set()),key=rk.get) for i in its},order
LABEL['p']=lambda a,b: label_pkg(a,b)
LABEL['p2']=lambda a,b: label_pkg(a,b,P2)
LABEL['p3']=lambda a,b: label_pkg(a,b,{},True)

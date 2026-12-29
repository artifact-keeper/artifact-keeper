"""Item-level dependency graph of backend/src production code (proof of concept)."""
import sys,os,re,collections,importlib.util
sys.setrecursionlimit(200000)
ROOT=os.environ.get('SRC_ROOT',os.getcwd()); SRC=ROOT+'/backend/src'
_sp=importlib.util.spec_from_file_location('lay',ROOT+'/scripts/ci/layering.py'); L=importlib.util.module_from_spec(_sp); _sp.loader.exec_module(L)
strip=L.strip
KW=set('as async await break const continue crate dyn else enum extern false fn for if impl in let loop match mod move mut pub ref return self Self static struct super trait true type unsafe use where while'.split())
class Item:
    __slots__=('mod','kind','name','s','e','text','clean','test','selfty','trait','idx','deps','methods','attr')
class Mod:
    __slots__=('path','file','lines','items','byname','imports','globs','children','reexp','test','alt')
MODS={}
VIS=r'(?:pub(?:\s*\([^)]*\))?\s+)?'
HEAD=re.compile(r'(?:#!?\[)|'+VIS+r'(?:(?:default|async|unsafe|const|extern(?:\s+"[^"]*"|\s+)?)\s+)*(fn|struct|enum|trait|union|type|static|const|mod|use|impl|macro_rules!)\b\s*(?:mut\s+)?((?:r#)?\w+)?')
def skip_balanced(t,i):
    d=0
    while i<len(t):
        c=t[i]
        if c in '([{': d+=1
        elif c in ')]}':
            d-=1
            if d==0: return i+1
        i+=1
    return i
def split_items(clean):
    """[(attr_start, start, end, kind, name)] of depth-0 items in clean text"""
    out=[];i=0;n=len(clean);astart=None
    while i<n:
        if clean[i].isspace(): i+=1;continue
        if clean.startswith('#',i):
            if astart is None: astart=i
            j=clean.index('[',i); inner=clean.startswith('#!',i); i=skip_balanced(clean,j)
            if inner: astart=None
            continue
        st=i; m=HEAD.match(clean,i)
        mr=re.compile(r'macro_rules!\s*(\w+)').match(clean,i)
        if mr: kind,name='macro_rules!',mr.group(1)
        elif m and m.group(1): kind,name=m.group(1),m.group(2)
        else:
            m2=re.compile(r'[\w:]+!').match(clean,i); kind,name=('call',m2.group(0)) if m2 else ('?',None)
        if kind=='const' and name is None: name='_'
        d=0;j=i
        semi=kind in('const','static','type','use')
        while j<n:
            c=clean[j]
            if c in '([{': d+=1
            elif c in ')]}':
                d-=1
                if d==0 and c=='}' and not semi:
                    j+=1;break
            elif c==';' and d==0: j+=1;break
            j+=1
        if kind=='macro_rules!':
            m3=re.compile(r'macro_rules!\s*(\w+)').match(clean,i); name=m3.group(1)
        out.append((astart if astart is not None else st,st,j,kind,name)); astart=None; i=j
    return out
def expand_use(tree):
    """'a::{b, c as d, e::*}' -> [(['a','b'],'b'),...]; glob name '*'"""
    tree=tree.strip(); res=[]
    def go(t,pre):
        t=t.strip()
        if not t: return
        if t.startswith('{'):
            body=t[1:t.rindex('}')]; d=0;cur=''
            for c in body:
                if c=='{': d+=1
                if c=='}': d-=1
                if c==',' and d==0: go(cur,pre);cur=''
                else: cur+=c
            go(cur,pre);return
        m=re.match(r'(::)?\s*(\w+|\*)\s*(.*)$',t,re.S)
        seg,rest=m.group(2),m.group(3).strip()
        if rest.startswith('::'): go(rest[2:],pre+[seg]);return
        al=re.match(r'as\s+(\w+)',rest)
        if seg=='*': res.append((pre,'*'))
        elif seg=='self': res.append((pre,al.group(1) if al else pre[-1]))
        else: res.append((pre+[seg],al.group(1) if al else seg))
    go(tree,[]);return res
def is_test_attr(clean_attr,raw_attr): return bool(re.search(r'#\[\s*cfg\s*\(\s*(test|all\s*\(\s*test)',clean_attr) or re.search(r'#\[\s*cfg\(\s*ak_test_shard',clean_attr) or re.search(r'#\[(tokio::)?test\b',clean_attr))
def add_mod(path,file,raw,test=False):
    m=Mod(); m.path=path;m.file=file;m.lines=raw;m.items=[];m.byname=collections.defaultdict(list);m.imports={};m.globs=[];m.children={};m.reexp=set();m.test=test;m.alt=collections.defaultdict(list)
    MODS[path]=m; clean=strip(raw)
    for a,s,e,kind,name in split_items(clean):
        it=Item(); it.mod=path;it.kind=kind;it.name=name
        # raw doc comments above belong to the item: extend a backwards over blank-in-clean lines that hold comments
        k=a
        ls=raw.rfind('\n',0,k)+1
        while ls>0:
            pl=raw.rfind('\n',0,ls-1)+1; line=raw[pl:ls-1].strip()
            if line.startswith('//') and not line.startswith('//!'): ls=pl
            else: break
        it.s=min(ls,a) if raw[ls:a].strip()=='' or raw[ls:a].lstrip().startswith('//') else a
        it.e=e; it.text=raw[it.s:e]; it.clean=clean[s:e]; it.attr=clean[a:s]; it.test=test or is_test_attr(clean[a:s],raw[a:s]); it.selfty=it.trait=None; it.deps=set(); it.methods=set()
        it.idx=len(m.items); m.items.append(it)
        if kind=='use':
            body=re.sub(r'^'+VIS+r'use\s+','',it.clean).rstrip(';')
            pub=it.clean.startswith('pub')
            for p,nm in expand_use(body):
                if nm=='*': m.globs.append((p,pub,it))
                if nm in m.imports and nm!='*': m.alt[nm].append(p); m.alt[nm].append(m.imports[nm][0])
                if nm=='*': pass
                elif nm not in m.imports or not it.test: m.imports[nm]=(p,pub,it)
        elif kind=='mod':
            if it.clean.rstrip().endswith(';'):
                base=os.path.dirname(file); stem=os.path.basename(file)[:-3]
                d=base if stem in('mod','lib') else base+'/'+stem
                if path and MODS[path].file!=file: d=d
                name=name.replace('r#','')
                f=f'{d}/{name}.rs'; f=f if os.path.exists(f) else f'{d}/{name}/mod.rs'
                m.children[name]=path+(name,)
                pth=re.search(r'path\s*=\s*"([^"]+)"',raw[a:s])
                if pth: f=base+'/'+pth.group(1)
                if os.path.exists(f): add_mod(path+(name,),f,open(f).read(),it.test)
                else: print('missing',path,name,f,file=sys.stderr)
            else:
                m.children[name]=path+(name,)
                o=it.clean.index('{'); inner=raw[s+o+1:e-1]
                add_mod(path+(name,),file+'#'+name,inner,it.test)
        elif kind=='call':
            body=it.clean[it.clean.index('!')+1:]
            for q in re.findall(r'\b(?:static(?:\s+ref)?|enum|struct|fn|const|mod|type)\s+(\w+)',body): m.byname[q].append(it)
            q=re.match(r'\s*[({\[]\s*(\w+)\s*,',body)
            if name=='str_enum!':
                z=re.match(r'\s*\(\s*(?:#\[[^\]]*\]\s*)*(\w+)\s*\{',body); m.byname[z.group(1)].append(it)
            if q: m.byname[q.group(1)].append(it)
            for z in re.finditer(r'(?:^|[{;}])\s*(?:#\[[^\]]*\]\s*)*fn\s+(\w+)',body): pass
            if name in('include!','wasmtime::component::bindgen!') or 'include_proto' in name: m.reexp.add(it)
        elif name and kind not in('impl','?'): m.byname[name].append(it)
def resolve(path,segs,seen=None):
    """-> ('item',Item,rest) | ('mod',path) | None (external/unknown)"""
    seen=seen or set()
    key=(path,tuple(segs))
    if key in seen: return None
    seen.add(key)
    m=MODS.get(path)
    if m is None or not segs: return ('mod',path) if m else None
    s0=segs[0]; rest=segs[1:]
    if s0=='crate': return resolve((),rest,seen) if rest else ('mod',())
    if s0=='self': return resolve(path,rest,seen) if rest else ('mod',path)
    if s0=='super': return resolve(path[:-1],rest,seen) if rest else ('mod',path[:-1])
    if s0 in m.children:
        c=m.children[s0]
        if c in MODS:
            return resolve(c,rest,seen) if rest else ('mod',c)
    if s0 in m.byname: return ('item',m.byname[s0],rest)
    if s0 in m.imports:
        p=m.imports[s0][0]
        if p and p[0]==s0 and len(p)==1: return None
        first=p[0]
        if first in('crate','self','super') or first in m.children or first in m.byname:
            return resolve(path,list(p)+rest,seen)
        return resolve(path,list(p)+rest,seen) if first!=s0 and first not in m.imports else None
    if m.reexp and s0 not in m.imports: 
        g=[]
        for p,pub,it in m.globs:
            t=resolve(path,list(p),set(seen))
            if t and t[0]=='mod' and t[1]!=path:
                r=resolve(t[1],segs,set(seen))
                if r: return r
        return ('item',list(m.reexp),rest)
    for p,pub,it in m.globs:
        if p and p[0] in('crate','self','super') or p and p[0] in m.children:
            t=resolve(path,list(p),set(seen))
            if t and t[0]=='mod' and t[1]!=path:
                r=resolve(t[1],segs,seen)
                if r: return r
            elif t and t[0]=='item': 
                return ('item',t[1],segs)
    return None
PATH=re.compile(r'(?<!\w)(?:\$?crate\s*::\s*|)(?:(?:r#)?\w+\s*::\s*)*(?:r#)?\w+')
def build():
    add_mod((),SRC+'/lib.rs',open(SRC+'/lib.rs').read())
    traits={}
    for p,m in MODS.items():
        for it in m.items:
            if it.kind=='trait': it.methods=set(re.findall(r'\bfn\s+(\w+)',it.clean))
    impl_of=collections.defaultdict(list)
    for p,m in MODS.items():
        trait_imports=[]
        for nm,(tp,pub,u) in m.imports.items():
            r=resolve(p,[nm])
            if r and r[0]=='item' and r[1][0].kind=='trait': trait_imports.append(r[1][0])
        for it in m.items:
            if it.kind=='use' : continue
            if it.kind=='mod':
                continue
            t=it.attr+' '+it.clean
            own=it.name
            for mm in PATH.finditer(t):
                tok=mm.group(0).replace('$','').replace('r#','')
                segs=[x.strip() for x in tok.split('::')]
                if segs[0] in KW and segs[0] not in('crate','self','super'): continue
                if segs[0]=='self' and len(segs)==1: continue
                if len(segs)==1:
                    # field access name / struct field init `name:` are noise but only matter if they name an item
                    j=mm.end()
                    k=mm.start()-1
                    while k>=0 and t[k] in ' \n': k-=1
                    if t[k:k+1]=='.' and t[k-1:k]!='.': continue
                    if re.match(r'\s*:(?!:)',t[j:j+4]) and segs[0][0].islower(): continue
                if segs[0] in m.alt:
                    for q in m.alt[segs[0]]:
                        if q and (q[0] in('crate','self','super') or q[0] in m.children):
                            r=resolve(p,list(q)+segs[1:])
                            if r and r[0]=='item': it.deps.update(x for x in r[1] if x is not it)
                for z in re.finditer(r'^',''): pass
                if len(segs)==1 and t[mm.end():mm.end()+1]=='!' :
                    for k in range(len(p),-1,-1):
                        z=[x for x in MODS[p[:k]].byname.get(segs[0],[]) if x.kind=='macro_rules!' and x is not it]
                        if z: it.deps.update(z); break
                r=resolve(p,segs)
                if r and r[0]=='item':
                    for x in r[1]:
                        if x is not it: it.deps.add(x)
                        else: pass
            loc=[]
            for um in re.finditer(r'\buse\s+([^;]+);',t):
                try: leaves=expand_use(um.group(1))
                except Exception: continue
                for lp,nm in leaves:
                    r=resolve(p,list(lp)) if lp else None
                    if not r: continue
                    if r[0]=='item': it.deps.update(x for x in r[1] if x is not it)
                    else: loc.append((nm,r[1]))
                    if nm!='*' and r[0]=='item' and r[1][0].kind=='trait': pass
            for al,mp in loc:
                if al=='*':
                    for w in set(re.findall(r'\b[A-Za-z_]\w*',t)):
                        r=resolve(mp,[w])
                        if r and r[0]=='item' and w in MODS[mp].byname: it.deps.update(x for x in r[1] if x is not it)
                else:
                    for w in re.findall(r'(?<![\w:])'+al+r'\s*::\s*((?:\w+\s*::\s*)*\w+)',t):
                        r=resolve(mp,[q.strip() for q in w.split('::')])
                        if r and r[0]=='item': it.deps.update(x for x in r[1] if x is not it)
            for w in re.findall(r'\b(?:default|serialize_with|deserialize_with|with|skip_serializing_if|value_parser|default_value_t|remote|try_from|from|into|bound)\s*=\s*"([\w:]+)"',it.text):
                r=resolve(p,w.split('::'))
                if r and r[0]=='item': it.deps.update(x for x in r[1] if x is not it)
                elif r and r[0]=='mod':
                    for q in ('serialize','deserialize'):
                        it.deps.update(MODS[r[1]].byname.get(q,[]))
            for w in set(re.findall(r'\{([A-Za-z_]\w*)(?::[^{}"]*)?\}',it.text)):
                r=resolve(p,[w])
                if r and r[0]=='item' and r[1][0].kind in('const','static'): it.deps.update(x for x in r[1] if x is not it)
            for tr in trait_imports:
                if any(re.search(r'\.\s*'+q+r'\b',t) for q in tr.methods): it.deps.add(tr)
            t=it.clean
            if it.kind=='call' and it.name=='redacted_debug!':
                r=resolve(p,[re.match(r'redacted_debug!\s*\(\s*(\w+)',t).group(1)])
                it.selfty=r[1][0]; impl_of[it.selfty].append(it)
            if it.kind=='impl':
                h=t[:t.index('{')] if '{' in t else t
                h=re.sub(r'^(unsafe\s+)?impl\s*','',h)
                if h.startswith('<'):
                    d=0
                    for i,c in enumerate(h):
                        if c=='<':d+=1
                        elif c=='>' and h[i-1]!='-':
                            d-=1
                            if d==0: h=h[i+1:];break
                h=re.split(r'\bwhere\b',h)[0]
                parts=re.split(r'\s+for\s+(?!<)',h)
                def ty(x):
                    x=re.sub(r"^[\s&*]*(?:'\w+\s+)?(?:mut\s+|dyn\s+)?",'',x.strip()); mm=re.match(r'(?:\w+\s*::\s*)*\w+',x)
                    if not mm: return None
                    r=resolve(p,[q.strip() for q in mm.group(0).split('::')]); return r[1][0] if r and r[0]=='item' else None
                if len(parts)>1: it.trait=ty(parts[0]); it.selfty=ty(parts[1])
                else: it.selfty=ty(parts[0])
                gen=[x for x in it.deps]
                if it.selfty: impl_of[it.selfty].append(it)
                elif it.trait: impl_of[it.trait].append(it)
                else:
                    # foreign trait for foreign type wrapper: e.g. From<Local> for Foreign
                    loc=[q for q in it.deps if q.kind in('struct','enum')]
                    if loc: impl_of[loc[0]].append(it)
    memo={}
    def md(x,st=()):
        if x in memo: return memo[x]
        if x in st: return set()
        o=set()
        for y in x.deps: o|=md(y,st+(x,)) if y.kind=='macro_rules!' else {y}
        memo[x]=o; return o
    for m in MODS.values():
        for it in m.items:
            if it.kind=='macro_rules!': continue
            z=[y for y in it.deps if y.kind=='macro_rules!']
            for y in z: it.deps.discard(y); it.deps|=md(y)-{it}
    return impl_of
def cat(p):
    if not p: return 'root'
    if p[0]=='api':
        if len(p)>2 and p[1]=='handlers': return 'h:'+p[2]
        if len(p)>1 and p[1]=='handlers': return 'h:mod'
        if len(p)>2 and p[1]=='middleware': return 'mw:'+p[2]
        return 'api:'+(p[1] if len(p)>1 else 'mod')
    if p[0]=='services': return 's:'+(p[1] if len(p)>1 else 'mod')
    return p[0]
def size(it): return len(re.sub(r'\s+',' ',it.clean))

"""Deployment-wide Google routing, with no private endpoints in the application."""
import copy
import hashlib
from functools import lru_cache
import json
import os
from pathlib import Path
import re
from urllib.parse import urlsplit
from google_services import routing_rules
from smart_names import parse_name, ALIASES, AIRPORTS

POLICY='Google 美国'
ROLES=('CN2','HK-US','AIRPORT-US')
def endpoint(node):
    """Match the same subscription endpoint across client field spellings; never export the key."""
    auth=node.get('uuid') or node.get('password') or node.get('auth') or ''
    hop = {k:v for k,v in node.items() if k in ('network','reality-opts','ws-opts','grpc-opts','h2-opts','http-opts','http-upgrade-opts','xhttp-opts','plugin','plugin-opts','dialer-proxy','private-key','public-key','obfs','obfs-password','ports','transport','flow','cipher') and v}
    identity=[str(node.get('type','')).lower(),str(node.get('server','')).rstrip('.').lower(),
              str(node.get('port','')),str(auth),str(node.get('servername') or node.get('sni') or ''),hop]
    return hashlib.sha256(json.dumps(identity,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()).hexdigest()

def key():
    name=os.environ.get('OMNISUB_GOOGLE_EGRESS_FILE')
    if not name:return None
    p=Path(name)
    if p.is_symlink() or not p.is_file():raise ValueError('美国出口策略文件不可用。')
    st=p.stat()
    return (p,st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns,st.st_ctime_ns)

@lru_cache(maxsize=4)
def registry(identity):
    path,_,_,size,_,_=identity
    if not 0<size<=131072:raise ValueError('美国出口策略文件无效。')
    data=json.loads(path.read_bytes())
    if not isinstance(data,dict) or data.get('format')!=1:raise ValueError('美国出口策略文件无效。')
    roles=data.get('endpoints')
    if not isinstance(roles,dict) or len(roles)>512 or not all(re.fullmatch('[a-f0-9]{64}',k) and tier in (*ROLES,'EXCLUDE') for k,tier in roles.items()):
        raise ValueError('美国出口策略文件无效。')
    address=data.get('probe_url','')
    if not re.fullmatch(r'https://[A-Za-z0-9.-]+/healthz\?egress=us',address):raise ValueError('美国出口检测地址无效。')
    return roles,address

_US_GEO = sorted(set(['美国','美國','US','USA','🇺🇸']+ALIASES['US']+AIRPORTS['US']),key=len,reverse=True)
_US_GEO_RE = '(?:'+'|'.join((r'(?<![A-Za-z])' if token[0].isascii() else '')+re.escape(token)+(r'(?![A-Za-z])' if token[-1].isascii() else '') for token in _US_GEO)+')'
_FALSE_US = re.compile(r'(?i)(?:非|伪|偽|假|不是|并非|並非|\bnot\b|\bno\b|\bnon\b|\bfake\b|\bpseudo\b)[ _-]*'+_US_GEO_RE)


def us_route_role(label):
    """Conservative original-label evidence; does not prove the physical exit IP."""
    if _FALSE_US.search(label):return None
    tags=list(re.finditer(r'(?i)(?<![A-Za-z0-9])(?:CN2|DIA)(?![A-Za-z0-9])',label))
    roles={match[0].upper() for match in tags}
    if len(roles)>1:return None
    for match in tags:
        if re.search(r'(?i)(?:不支持|不是|非|无|無|not|no|non|without)[ _-]*$',label[:match.start()]) or re.match(r'(?i)[ _-]*(?:不可用|不支持|失效|unavailable|unsupported|disabled|fake)',label[match.end():]):
            return None
    # Only this explicit direction is accepted. Replace it with US solely for
    # detecting additional/conflicting countries, never to rewrite an exported name.
    forward=r'(?i)(?<![A-Za-z])(?:香港|Hong[ -]?Kong|HK)(?![A-Za-z])\s*(?:入口)?\s*(?:→|->|转|轉|\bto\b)\s*(?:美国|美國|美(?![国國A-Za-z])|United States(?![A-Za-z])|USA?(?![A-Za-z]))\s*(?:出口|落地)?'
    matches=list(re.finditer(forward,label))
    if len(matches)>1:return None
    remaining=re.sub(forward,' US ',label)
    if re.search(r'→|->|=>|转|轉|返|回|经|經|到|至|中继|中繼|入口|(?i:\bvia\b|\brelay\b|\bto\b)',remaining):
        return None
    if parse_name(remaining,{'mode':'smart','version':'smart-v2'})['region'] != 'US':
        return None
    if matches:return 'HK-US'
    return 'CN2' if roles=={'CN2'} else 'AIRPORT-US'



def members(fixed, incoming, aliases=None):
    identity=key(); roles=registry(identity)[0] if identity else {}
    tiers={r:[] for r in ROLES};seen=set()
    for static, seq in ((True,fixed),(False,incoming)):
        for node in seq:
            digest=endpoint(node);label=node['name']
            role=roles.get(digest)
            if not static and node.get('dialer-proxy'):continue
            if not static and not identity and not role: role=us_route_role((aliases or {}).get(label,label))
            if role not in tiers or (digest in seen and digest in roles):continue
            if digest in roles:seen.add(digest)
            tiers[role].append(label)
    candidates=[n for tier in ROLES for n in tiers[tier]]
    return (['REJECT']+candidates) if identity else (candidates or ['REJECT'])

_PREFIX=tuple(routing_rules(POLICY))
_SUFFIXES=frozenset(x.split(',')[1] for x in _PREFIX if x.startswith('DOMAIN-SUFFIX,'))
_EXACT=frozenset(x.split(',')[1] for x in _PREFIX if x.startswith('DOMAIN,'))
def google_domain(host):
    host=host.lower().rstrip('.')
    return host in _EXACT or any('.'.join(host.split('.')[i:]) in _SUFFIXES for i in range(host.count('.')+1))

def _dns(value, target):
    if isinstance(value,dict):return {k:_dns(v,target) for k,v in value.items()}
    if isinstance(value,list):return [_dns(v,target) for v in value]
    if not isinstance(value,str) or '://' not in value or '#' not in value:return value
    base,_,fragment=value.partition('#');host=urlsplit(base).hostname or ''
    if not (google_domain(host) or host in ('8.8.8.8','8.8.4.4','2001:4860:4860::8888','2001:4860:4860::8844')):return value
    # Replace a pre-existing explicit egress override, retaining query modifiers.
    return base+'#'+target+('&'+fragment.split('&',1)[1] if '&' in fragment else '')

def install(profile,identity):
    roles,probe=registry(identity)
    result=copy.deepcopy(profile);cfg=result['config'];groups=cfg['proxy-groups']
    if any(g['name']==POLICY for g in groups) or any(n['name']==POLICY for n in cfg.get('proxies',[])):
        raise ValueError('Google 出口策略与已有名称冲突。')
    if result.get('locked') and not {'CN2','HK-US'} <= {roles.get(endpoint(n)) for n in cfg.get('proxies',[])}:
        raise ValueError('专用模板缺少已核对的美国主备线路。')
    groups.append({'name':POLICY,'type':'fallback','url':probe,'expected-status':'204','interval':60,'lazy':False,'site-routes':'us-egress','proxies':['REJECT']})
    original=cfg['rules']
    def covered(line):
        fields=line.split(',')
        if fields[0]=='DOMAIN':return google_domain(fields[1])
        if fields[0]=='DOMAIN-SUFFIX':
            domain=fields[1].lower().rstrip('.')
            return any('.'.join(domain.split('.')[i:]) in _SUFFIXES for i in range(domain.count('.')+1))
        return False
    cfg['rules']=[*_PREFIX,*(r for r in original if not covered(r))]
    if 'dns' in cfg:cfg['dns']=_dns(cfg['dns'],POLICY)
    return result


def tune_stash(group,nodes):
    # Stash shares node-level health results across groups and does not document
    # Mihomo's expected-status. Only independently verified endpoints are included.
    if not key():return
    group.pop('expected-status',None)
    selected=set(group['proxies'])-{'REJECT'}
    for node in nodes:
        if node['name'] in selected:node['benchmark-url']=group['url']
    if selected:group['proxies']=[n for n in group['proxies'] if n!='REJECT']

def protect_custom(cfg, target):
    """Apply the deployment policy to a user-created full YAML configuration."""
    identity=key()
    if not identity or target not in ('clash','stash'):return cfg
    cfg=install({'config':cfg}, identity)['config']
    group=cfg['proxy-groups'][-1]
    group.pop('site-routes')
    nodes=cfg.get('proxies',[])
    group['proxies']=members([],nodes)
    if target=='stash':tune_stash(group,nodes)
    return cfg

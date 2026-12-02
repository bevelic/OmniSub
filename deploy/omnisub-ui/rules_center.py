"""Versioned local templates, an authenticated editor and deterministic policy export."""
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import sqlite3
import time
from contextlib import closing, contextmanager
from pathlib import Path

import yaml
import site_profiles as profiles
import site_rule_overrides as site_rules
from flask import Blueprint, jsonify, request

bp = Blueprint("rules_center", __name__)
COOKIE = "__Host-omnisub-admin"
TARGETS = ["clash", "clashr", "stash", "surge", "loon", "surfboard", "singbox"]
ACTIONS = ("DIRECT", "PROXY", "REJECT")
KINDS = ("template", "rename")
LAN = ["127.0.0.0/8","10.0.0.0/8","172.16.0.0/12","192.168.0.0/16","169.254.0.0/16","::1/128","fc00::/7","fe80::/10"]
BUILTINS = {
    "default": ("template","基础代理规则",{"rules":[],"fallback":"PROXY"}),
    "direct": ("template","全部直连",{"rules":[],"fallback":"DIRECT"}),
    "lan": ("template","局域网直连，其余代理",{"rules":[{"type":"IP-CIDR6" if ":" in n else "IP-CIDR","value":n,"action":"DIRECT"} for n in LAN],"fallback":"PROXY"}),
    "smart": ("rename","经典地区与编号",{"mode":"smart","version":"smart-v1","keep_words":[],"keep_multiplier":False}),
}
# New forms select these explicit versions; smart@1 remains the archived algorithm.
for _key,_title,_words,_numbering in (
    ('smart-general','通用地区与编号',['Netflix','Disney+','OpenAI','Claude'],'preserve'),
    ('smart-sequential','地区与顺序编号',['Netflix','Disney+','OpenAI','Claude'],'sequential'),
    ('smart-labels','地区与业务标签',['Netflix','Disney+','OpenAI','Claude','游戏','家宽','原生','流媒体','IPLC','IEPL','BGP','CN2','GIA'],'preserve'),
):
    BUILTINS[_key]=('rename',_title,dict(mode='smart',version='smart-v2',keep_words=_words,keep_multiplier=True,numbering=_numbering))

class RuleError(ValueError):
    def __init__(self, message, status=422):
        super().__init__(message)
        self.status=status

@bp.app_errorhandler(RuleError)
def rule_error(e):
    response=jsonify(error=str(e))
    if e.status==429: response.headers['Retry-After']='600'
    return response,e.status

def require(ok,msg,status=422):
    if not ok: raise RuleError(msg,status)

def schema(con):
    con.executescript("""
CREATE TABLE IF NOT EXISTS items(id TEXT PRIMARY KEY,kind TEXT NOT NULL,version INTEGER NOT NULL DEFAULT 0,revision INTEGER NOT NULL DEFAULT 0,deleted INTEGER NOT NULL DEFAULT 0,draft TEXT);
CREATE TABLE IF NOT EXISTS versions(id TEXT NOT NULL,version INTEGER NOT NULL,title TEXT NOT NULL,body TEXT NOT NULL,at INTEGER NOT NULL,PRIMARY KEY(id,version));
CREATE TABLE IF NOT EXISTS template_sources(id TEXT NOT NULL,version INTEGER NOT NULL,source TEXT NOT NULL,PRIMARY KEY(id,version));
CREATE TABLE IF NOT EXISTS defaults(kind TEXT PRIMARY KEY,id TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS auth(token TEXT PRIMARY KEY,csrf TEXT NOT NULL,issued INTEGER NOT NULL,seen INTEGER NOT NULL,epoch TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS attempts(peer TEXT NOT NULL,at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS attempts_at ON attempts(at);
CREATE TABLE IF NOT EXISTS cooldowns(peer TEXT PRIMARY KEY,until INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS private_kv(k TEXT PRIMARY KEY,v TEXT NOT NULL);
""")

@contextmanager
def db(write=False):
    path=os.getenv("OMNISUB_RULES_DB","/state/rules.sqlite3")
    Path(path).parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    with closing(sqlite3.connect(path,timeout=5,isolation_level=None)) as con:
        con.row_factory=sqlite3.Row
        schema(con)
        con.execute("BEGIN IMMEDIATE" if write else "BEGIN")
        try:
            yield con
            con.commit()
        except BaseException:
            con.rollback()
            raise

def pin():
    v=os.getenv('OMNISUB_ADMIN_PIN','')
    return v if re.fullmatch(r'[0-9]{6}',v) and os.getenv('OMNISUB_ADMIN_ENABLED','1')=='1' else ''

def origin():
    host=os.getenv('PUBLIC_HOST','')
    require(host and request.headers.get('Origin')=='https://'+host,'请从本站管理页提交。',403)

def fingerprint(s):
    return hashlib.sha256(s.encode()).hexdigest()

def epoch(c,create=True):
    row=c.execute("SELECT v FROM private_kv WHERE k='admin-salt'").fetchone()
    if not row and not create: return ''
    if not row:
        c.execute("INSERT OR IGNORE INTO private_kv VALUES ('admin-salt',?)",(secrets.token_hex(32),))
        row=c.execute("SELECT v FROM private_kv WHERE k='admin-salt'").fetchone()
    return hmac.new(bytes.fromhex(row[0]),pin().encode(),hashlib.sha256).hexdigest()

def current(c):
    token=request.cookies.get(COOKIE,'')
    if not pin() or not re.fullmatch('[A-Za-z0-9_-]{43}',token): return None
    key=fingerprint(token)
    row=c.execute("SELECT * FROM auth WHERE token=?",(key,)).fetchone()
    now=int(time.time())
    if not row: return None
    if row['issued']<=now-28800 or row['seen']<=now-1800 or not hmac.compare_digest(row['epoch'],epoch(c)):
        c.execute("DELETE FROM auth WHERE token=?",(key,))
        return None
    c.execute("UPDATE auth SET seen=? WHERE token=?",(now,key))
    return row

def admin(c,write=False):
    r=current(c)
    require(r,'请先解锁规则中心。',401)
    if write:
        origin()
        require(hmac.compare_digest(r['csrf'].encode(),request.headers.get('X-CSRF-Token','').encode()),'管理会话校验失败，请重新解锁。',403)
    return r

@bp.get('/api/admin/session')
def session():
    with db(True) as c:
        r=current(c)
        return jsonify(authenticated=bool(r),configured=bool(pin()),**({'csrf':r['csrf']} if r else {}))

def verify_pin(supplied):
    """Share login rate limits without granting a management session."""
    origin()
    val=pin()
    require(val,'本站未启用规则管理。',503)
    now=int(time.time())
    peer=request.remote_addr or '-'
    # In this deployment the web service binds only to loopback and OpenResty
    # overwrites this header. Do not trust client-supplied forward chains.
    if os.getenv('OMNISUB_TRUST_EDGE','0')=='1':
        try:peer=str(ipaddress.ip_address(request.headers.get('X-Omnisub-Peer','')))
        except ValueError:pass
    peer=fingerprint(peer)
    with db(True) as c:
        c.execute('DELETE FROM attempts WHERE at<=?',(now-600,))
        c.execute('DELETE FROM auth WHERE issued<=? OR seen<=?',(now-28800,now-1800))
        bad=c.execute('SELECT count(*) FROM attempts WHERE peer=?',(peer,)).fetchone()[0]
        global_bad=c.execute('SELECT count(*) FROM attempts WHERE at>?',(now-60,)).fetchone()[0]
        c.execute('DELETE FROM cooldowns WHERE until<=?',(now,))
        locked=c.execute('SELECT 1 FROM cooldowns WHERE peer=?',(peer,)).fetchone()
        if locked or bad>=5 or global_bad>=30:raise RuleError('尝试过于频繁，请稍后再试。',429)
        good=isinstance(supplied,str) and re.fullmatch(r'[0-9]{6}',supplied) and hmac.compare_digest(supplied,val)
        if good:
            c.execute('DELETE FROM attempts WHERE peer=?',(peer,))
        else:
            c.execute('INSERT INTO attempts VALUES(?,?)',(peer,now))
            if bad==4:c.execute('INSERT OR REPLACE INTO cooldowns VALUES(?,?)',(peer,now+600))
        authorized_epoch=epoch(c) if good else None
    require(good,'PIN 不正确。',401)
    return authorized_epoch

@bp.post('/api/admin/unlock')
def unlock():
    data=request.get_json(silent=True)
    authorized_epoch=verify_pin(data.get('pin','') if isinstance(data,dict) else '')
    t=secrets.token_urlsafe(32);csrf=secrets.token_urlsafe(32)
    now=int(time.time())
    with db(True) as c:
        c.execute('INSERT INTO auth VALUES(?,?,?,?,?)',(fingerprint(t),csrf,now,now,authorized_epoch))
    response=jsonify(authenticated=True,csrf=csrf)
    response.set_cookie(COOKIE,t,max_age=28800,secure=True,httponly=True,samesite='Strict',path='/')
    return response

@bp.post('/api/admin/lock')
def lock():
    with db(True) as c:
        r=admin(c,True)
        c.execute('DELETE FROM auth WHERE token=?',(r['token'],))
    response=jsonify(authenticated=False)
    response.delete_cookie(COOKIE,secure=True,httponly=True,samesite='Strict',path='/')
    return response

def canonical_domain(v):
    try:
        v=v.rstrip('.').encode('idna').decode('ascii').lower()
    except (ValueError,UnicodeError): raise RuleError('域名格式无效。')
    require(0<len(v)<=253 and all(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?',l) for l in v.split('.')),'域名格式无效。')
    return v

def validate(kind,body):
    require(isinstance(body,dict),'规则内容无效。')
    if kind=='rename':
        from rename_rules import NameRule
        if body.get('mode')=='smart':
            from smart_names import validate_rule
            return validate_rule(body)
        else:NameRule(body)
        return body
    require(set(body)=={'rules','fallback'} and body['fallback'] in ACTIONS and isinstance(body['rules'],list) and len(body['rules'])<=256,'模板需指定兜底动作，最多 256 条规则。')
    accepted=[]
    for i,r in enumerate(body['rules'],1):
        require(isinstance(r,dict) and set(r)=={'type','value','action'} and r['action'] in ACTIONS and isinstance(r['value'],str),f'第 {i} 条规则格式无效。')
        t,v=r['type'],r['value'].strip()
        if t in ('DOMAIN','DOMAIN-SUFFIX'):
            v=canonical_domain(v)
            if any(a['type']=='DOMAIN-SUFFIX' and (v==a['value'] or v.endswith('.'+a['value'])) or a['type']==t and a['value']==v for a in accepted): raise RuleError(f'第 {i} 条域名已被前面的规则覆盖。')
        else:
            require(t in ('IP-CIDR','IP-CIDR6'),'不支持这种规则类型。')
            try:n=ipaddress.ip_network(v,strict=True)
            except ValueError:raise RuleError(f'第 {i} 条网段格式无效或含主机位。')
            require(n.version==(6 if t=='IP-CIDR6' else 4),f'第 {i} 条 IP 版本不符。')
            require(not any(a['type']==t and n.subnet_of(ipaddress.ip_network(a['value'])) for a in accepted),f'第 {i} 条网段已被前面的规则覆盖。')
            v=str(n)
        accepted.append({'type':t,'value':v,'action':r['action']})
    return {'rules':accepted,'fallback':body['fallback']}


# A deliberately bounded subset of loadExternalYAML/readRuleset. No resource
# fetching or execution is involved; published JSON remains the storage format.
TEMPLATE_GROUPS = [{'name':'Proxy','type':'select','rule':['.*','[]DIRECT']}]

class TemplateLoader(yaml.SafeLoader):
    depth = 0

    def compose_node(self, parent, index):
        require(not self.check_event(yaml.AliasEvent), '模板不支持 YAML 别名。')
        require(self.depth < 16, '模板 YAML 嵌套过深。')
        self.depth += 1
        try:
            return super().compose_node(parent, index)
        finally:
            self.depth -= 1

def template_mapping(loader,node):
    result={}
    for k,v in node.value:
        key=loader.construct_object(k,deep=True)
        require(isinstance(key,str) and key not in result,'模板字段重复或字段名无效。')
        result[key]=loader.construct_object(v,deep=True)
    return result

TemplateLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG,template_mapping)

def parse_template_yaml(source):
    require(isinstance(source,str) and len(source.encode('utf-8'))<=65536,'模板 YAML 最多 64 KiB。')
    try:doc=yaml.load(source,Loader=TemplateLoader)
    except yaml.MarkedYAMLError as e:
        mark=e.problem_mark
        raise RuleError(f'模板 YAML 第 {mark.line+1} 行、第 {mark.column+1} 列格式无效。' if mark else '模板 YAML 格式无效。') from e
    except (yaml.YAMLError,RecursionError,ValueError) as e:
        if isinstance(e,RuleError):raise
        raise RuleError('模板 YAML 格式无效。')
    require(isinstance(doc,dict) and set(doc)=={'custom'},'模板顶层必须只有 custom；不接受成品客户端配置。')
    custom=doc['custom']
    require(isinstance(custom,dict) and set(custom)<= {'enable_rule_generator','overwrite_original_rules','proxy_groups','rulesets'},'custom 含未支持字段；不允许远程资源、import 或 script。')
    require(custom.get('enable_rule_generator') is True and custom.get('overwrite_original_rules') is True,'模板必须启用规则生成并覆盖原规则。')
    require('proxy_groups' not in custom or custom['proxy_groups'] in (TEMPLATE_GROUPS,[dict(TEMPLATE_GROUPS[0],name='PROXY')]),'proxy_groups 只支持标准 Proxy select 组（rule: [".*", "[]DIRECT"]）。')
    entries=custom.get('rulesets')
    require(isinstance(entries,list) and 1<=len(entries)<=257,'rulesets 需包含最多 256 条内联规则和末尾 FINAL。')
    rules=[];fallback=None
    for i,entry in enumerate(entries):
        require(isinstance(entry,dict) and set(entry)=={'rule','group'} and isinstance(entry['rule'],str) and isinstance(entry['group'],str),'rulesets 仅支持 rule 与 group 内联字段。')
        action='PROXY' if entry['group']=='Proxy' else entry['group']
        require(action in ACTIONS,'group 仅支持 DIRECT、PROXY、REJECT。')
        parts=entry['rule'].split(',')
        if parts[0] in ('FINAL','MATCH'):
            require(len(parts)==1 and i==len(entries)-1,'FINAL/MATCH 必须是最后一条且不含策略；策略写在 group。')
            fallback=action
        else:
            require(len(parts)==2 or (len(parts)==3 and parts[0] in ('IP-CIDR','IP-CIDR6') and parts[2]=='no-resolve'),'内联 rule 不含策略，仅 IP 网段可带 no-resolve。')
            rules.append(dict(type=parts[0],value=parts[1],action=action))
    require(fallback is not None,'模板末尾需指定 FINAL 或 MATCH。')
    return validate('template',dict(rules=rules,fallback=fallback))

def template_yaml(body):
    entries=[dict(rule=','.join((r['type'],r['value']))+(',no-resolve' if r['type'].startswith('IP-') else ''),group='Proxy' if r['action']=='PROXY' else r['action']) for r in body['rules']]
    entries.append(dict(rule='FINAL',group='Proxy' if body['fallback']=='PROXY' else body['fallback']))
    return yaml.safe_dump({'custom':{'enable_rule_generator':True,'overwrite_original_rules':True,'proxy_groups':TEMPLATE_GROUPS,'rulesets':entries}},allow_unicode=True,sort_keys=False)

def request_body(kind,data):
    if 'template_yaml' in data:
        require(kind=='template','仅分流模板接受 template_yaml。')
        return parse_template_yaml(data['template_yaml'])
    return validate(kind,data.get('body'))

def add_template_yaml(o,c=None):
    if o['kind']!='template':return o
    def source(version,body):
        row=c.execute('SELECT source FROM template_sources WHERE id=? AND version=?',(o['id'],version)).fetchone() if c else None
        return row[0] if row else template_yaml(body)
    o['template_yaml']=source(o.get('version',0),o['body'])
    if o.get('draft'):o['draft']['template_yaml']=source(0,o['draft']['body'])
    for h in o.get('history',[]):h['template_yaml']=source(h['version'],h['body'])
    return o

def built(c,key):
    k,t,b=BUILTINS[key];d=c.execute('SELECT id FROM defaults WHERE kind=?',(k,)).fetchone()
    return dict(id=key,kind=k,title=t,body=b,builtin=True,is_default=key==(d[0] if d else ('smart-general' if k=='rename' else 'default')),version=1,revision=0,deleted=False,targets=TARGETS if k=='template' else [],history=[],draft=None)

def site_profile(key):
    try:
        return site_rules.resolve(key,profiles.load)
    except ValueError as error:
        raise RuleError(str(error),getattr(error,"status",422)) from error

def custom_targets():
    return ["clash","stash"] if os.getenv("OMNISUB_GOOGLE_EGRESS_FILE") else TARGETS

def preferred_template(target):
    """Resolve the current default once, when issuing a new subscription."""
    with db() as c:
        row=c.execute("SELECT id FROM defaults WHERE kind='template'").fetchone()
        key=row[0] if row else 'default'
        if key.startswith('site-'):
            profile=site_profile(key)
            return site_rules.state(key,profile)['ref'] if not profile.get('locked',False) and target in profile['targets'] else 'default'
        if key in BUILTINS or target not in custom_targets():
            return key if key in BUILTINS else 'default'
        rule=item(c,key)
        return f"{key}@{rule['version']}"

def site_item(c,key,private,detail=False):
    profile=site_profile(key)
    row=c.execute("SELECT id FROM defaults WHERE kind='template'").fetchone()
    result=dict(id=key,kind='template',title=profile['title'],targets=profile['targets'],
                display_rules=[] if profile.get('locked') and not private else profiles.summarize(profile),site_profile=True,builtin=True,
                locked=bool(profile.get('locked')),format=profile.get('format',1),sort_order=profile.get('sort_order',0),
                is_default=bool(row and row[0]==key),version=1,body=None)
    if not profile.get('locked') and profiles.has_site_routes(profile) and os.getenv('OMNISUB_ROUTE_DONORS'):
        result['route_unlock']=True
    if private:
        result.update(revision=0,deleted=False,history=[],draft=None)
    result.update(site_rules.state(key,profile,private and detail))
    if result['version'] and (private or not profile.get('locked')):
        result['display_rules']=profiles.summarize(site_rules.resolve(result['ref'],lambda _:profile))
    return result

def item(c,key,private=False,detail=False):
    if key.startswith('site-'):
        return site_item(c,key,private,detail)
    if key in BUILTINS:
        result=built(c,key)
        if not private:
            for f in ("draft","history","revision","deleted"):result.pop(f,None)
        return add_template_yaml(result,c) if private else result
    r=c.execute('SELECT * FROM items WHERE id=?',(key,)).fetchone()
    require(r and (private or (r['version'] and not r['deleted'])),'规则不存在。',404)
    v=c.execute('SELECT * FROM versions WHERE id=? AND version=?',(key,r['version'])).fetchone()
    draft=json.loads(r['draft']) if r['draft'] else None
    d=c.execute('SELECT id FROM defaults WHERE kind=?',(r['kind'],)).fetchone()
    o=dict(id=key,kind=r['kind'],title=v['title'] if v else draft['title'],body=json.loads(v['body']) if v else draft['body'],builtin=False,is_default=bool(d and d[0]==key),version=r['version'],targets=custom_targets() if r['kind']=='template' else [])
    if private:o.update(revision=r['revision'],draft=draft,deleted=bool(r['deleted']),history=[dict(version=h['version'],title=h['title'],body=json.loads(h['body']),at=h['at'],action='publish') for h in c.execute('SELECT * FROM versions WHERE id=? ORDER BY version DESC',(key,))] if detail else [])
    return add_template_yaml(o,c) if private else o

def list_items(c,private=False):
    builtin_keys=[key for key in BUILTINS if not (os.getenv("OMNISUB_SITE_CATALOG_ONLY")=="1" and key in ("default","direct","lan"))]
    keys=builtin_keys+[r['id'] for r in profiles.catalog()]+[r[0] for r in c.execute('SELECT id FROM items'+('' if private else ' WHERE deleted=0 AND version>0')+' ORDER BY rowid')]
    return sorted([item(c,i,private) for i in keys],key=lambda row:row.get('sort_order',100))

@bp.get('/api/rules')
def catalog():
    with db() as c:return jsonify(items=list_items(c))

@bp.get('/api/admin/rules')
def manage():
    with db(True) as c:
        admin(c)
        return jsonify(items=list_items(c,True))

@bp.get('/api/admin/rules/<key>')
def read_item(key):
    with db(True) as c:
        admin(c)
        return jsonify(item=item(c,key,True,True))

@bp.post('/api/admin/rules')
@bp.post('/api/admin/rules/<key>')
def change(key=None):
    data=request.get_json(silent=True)
    with db(True) as c:
        admin(c,True)
        require(isinstance(data,dict),'缺少规则内容。')
        action=data.get('action')
        if key in ('default','direct','lan') and action=='default':
            require(not (os.getenv('OMNISUB_SITE_CATALOG_ONLY')=='1'), '此模板已停止新建。')
            require(type(data.get('revision')) is int and data['revision']==0,'模板版本无效。')
            c.execute("INSERT OR REPLACE INTO defaults VALUES ('template',?)",(key,))
            return jsonify(item=item(c,key,True,True))
        if key and key.startswith('site-'):
            try:base,version=site_rules.split(key)
            except site_rules.OverlayError as error:raise RuleError(str(error),error.status) from error
            require(version is None,'请使用模板身份编辑业务规则。')
            profile=site_profile(base)
            if action=='default':
                require(not profile.get('locked'), '受限模板不能设为匿名默认。')
                require(type(data.get('revision')) is int and data['revision']==site_rules.state(base,profile)['revision'],'其他窗口已修改，请重新加载后再保存。',409)
                c.execute("INSERT OR REPLACE INTO defaults VALUES ('template',?)",(base,))
            else:
                try:site_rules.publish(base,profile,data.get('revision'),data.get('template_yaml'),action,TemplateLoader,profiles.validate)
                except site_rules.OverlayError as error:raise RuleError(str(error),error.status) from error
            return jsonify(item=site_item(c,base,True,True))
        if key is None:
            k=data.get('kind')
            require(k in KINDS and action in ('draft','publish'),'新规则参数无效。')
            key='u-'+secrets.token_hex(10)
            c.execute('INSERT INTO items(id,kind) VALUES (?,?)',(key,k))
        else:
            require(key not in BUILTINS,'请将内置项编辑为副本。')
        r=c.execute('SELECT * FROM items WHERE id=?',(key,)).fetchone()
        require(r,'规则不存在。',404)
        require(type(data.get('revision',0)) is int and data.get('revision',0)==r['revision'],'其他窗口已修改，请重新加载后再保存。',409)
        require(not r['deleted'] or action=='restore','请先恢复已删除的规则。',409)
        if action in ('draft','publish'):
            title=data.get('title')
            require(isinstance(title,str) and 0<len(title.strip())<=80 and all(ch.isprintable() for ch in title),'名称需为 1 至 80 个可显示字符。')
            title=title.strip();body=request_body(r['kind'],data)
            if action=='draft':c.execute('UPDATE items SET draft=? WHERE id=?',(json.dumps(dict(title=title,body=body),ensure_ascii=False),key))
            else:
                n=r['version']+1
                c.execute('INSERT INTO versions VALUES (?,?,?,?,?)',(key,n,title,json.dumps(body,ensure_ascii=False),int(time.time())))
                c.execute('UPDATE items SET version=?,draft=NULL WHERE id=?',(n,key))
            if r['kind']=='template':
                source_version=0 if action=='draft' else n
                c.execute('DELETE FROM template_sources WHERE id=? AND version=?',(key,source_version))
                if 'template_yaml' in data:c.execute('INSERT INTO template_sources VALUES (?,?,?)',(key,source_version,data['template_yaml']))
                if action=='publish':c.execute('DELETE FROM template_sources WHERE id=? AND version=0',(key,))
        elif action=='default':
            require(r['version'],'请先发布。')
            c.execute('INSERT OR REPLACE INTO defaults VALUES (?,?)',(r['kind'],key))
        elif action in ('delete','restore'):
            c.execute('UPDATE items SET deleted=? WHERE id=?',(action=='delete',key))
            if action=='delete':c.execute('DELETE FROM defaults WHERE id=?',(key,))
        else:raise RuleError('未知操作。')
        c.execute('UPDATE items SET revision=revision+1 WHERE id=?',(key,))
        return jsonify(item=item(c,key,True,True))

@bp.post('/api/admin/test')
def match():
    with db(True) as c:admin(c,True)
    d=request.get_json(silent=True)
    require(isinstance(d,dict) and isinstance(d.get('input'),str),'请输入待测试域名或 IP。')
    b=request_body('template',d);v=d['input'].strip()
    try:ip=ipaddress.ip_address(v)
    except ValueError:ip=None;v=canonical_domain(v)
    for i,r in enumerate(b['rules']):
        t,x=r['type'],r['value']
        if ((ip is not None and t.startswith('IP-') and ip in ipaddress.ip_network(x)) or
                (ip is None and (t=='DOMAIN' and v==x or t=='DOMAIN-SUFFIX' and (v==x or v.endswith('.'+x))))):
            return jsonify(index=i,action=r['action'])
    return jsonify(index=None,action=b['fallback'])

def resolve(ref,kind,allow_archived=False):
    require(isinstance(ref,str),'规则引用无效。')
    m=re.fullmatch(r'(u-[a-f0-9]{20}|smart|smart-general|smart-sequential|smart-labels)@([1-9][0-9]{0,7})',ref)
    require(m,'请选择已发布的规则版本。')
    key,num=m[1],int(m[2])
    if key in BUILTINS:
        require(kind=='rename' and BUILTINS[key][0]=='rename' and num==1,'预设版本不存在。')
        return BUILTINS[key][2]
    with db() as c:
        r=c.execute('SELECT kind,deleted,body FROM versions JOIN items USING(id) WHERE id=? AND versions.version=?',(key,num)).fetchone()
        require(r and r['kind']==kind and (allow_archived or not r['deleted']),'找不到已发布的规则版本。')
        return json.loads(r['body'])

def rule_output(t,raw,b):
    """Embed the bounded rule language in an already verified local proxy group."""
    def group(a):return 'Proxy' if a=='PROXY' else a
    lines=[','.join((r['type'],r['value'],group(r['action'])))+(',no-resolve' if r['type'].startswith('IP-') else '') for r in b['rules']]
    if t in ('clash','clashr','stash'):
        cfg=yaml.safe_load(raw)
        require(any(g.get('name')=='Proxy' for g in cfg.get('proxy-groups',[])),'配置缺少标准代理组。')
        cfg['rules']=lines+['MATCH,'+group(b['fallback'])]
        if os.getenv('OMNISUB_GOOGLE_EGRESS_FILE') and t in ('clash','stash'):
            from site_egress import protect_custom
            try: cfg=protect_custom(cfg,t)
            except ValueError as error: raise RuleError(str(error)) from error
        return yaml.safe_dump(cfg,allow_unicode=True,sort_keys=False).encode()
    if t in ('surge','surfboard','loon'):
        txt=raw.decode()
        require(re.search(r'(?im)^Proxy\s*=\s*select\b',txt),'配置缺少标准代理组。')
        pattern=r'(?ims)(^\[Rule\][^\S\r\n]*\r?\n).*?(?=^\[|\Z)'
        data,n=re.subn(pattern,lambda m:m[1]+'\n'.join(lines+['FINAL,'+group(b['fallback'])])+'\n\n',txt)
        require(n==1,'未找到唯一规则段。')
        return data.encode()
    require(t=='singbox','此客户端暂不支持自定义分流。')
    cfg=json.loads(raw);route=cfg.get('route',{});before={o.get('tag') for o in cfg.get('outbounds',[])}
    require('Proxy' in before and 'DIRECT' in before,'配置缺少标准策略。')
    def action(a):
        return {'action':'reject'} if a=='REJECT' else {'outbound':group(a)}
    rr=[{ {'DOMAIN':'domain','DOMAIN-SUFFIX':'domain_suffix','IP-CIDR':'ip_cidr','IP-CIDR6':'ip_cidr'}[r['type']]:[r['value']],**action(r['action'])} for r in b['rules']]
    if b['fallback']=='REJECT':
        # A rule with no match condition applies to all traffic.
        rr.append({'action':'reject'});route['final']='Proxy'
    else:route['final']=group(b['fallback'])
    route['rules']=rr;cfg['route']=route
    return json.dumps(cfg,ensure_ascii=False,indent=2).encode()

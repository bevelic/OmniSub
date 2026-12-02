"""Versioned business-rule overlays; never stores proxy configuration or credentials."""
import copy
import json
import os
import re
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path

import yaml

REF = re.compile(r'(site-[a-f0-9]{24})(?:@([1-9][0-9]{0,7}))?')
GOOGLE = re.compile(r'google|gstatic|googleapis|googleusercontent|youtube|ytimg|googlesyndication|doubleclick', re.I)

class OverlayError(ValueError):
    def __init__(self, message, status=422):
        super().__init__(message)
        self.status = status

def need(ok, message, status=422):
    if not ok: raise OverlayError(message, status)

def split(ref):
    match = REF.fullmatch(ref) if isinstance(ref, str) else None
    need(match, '站点规则引用无效。')
    return match[1], int(match[2]) if match[2] else None

@contextmanager
def db(write=False):
    default = os.getenv('OMNISUB_RULES_DB', '/state/rules.sqlite3') + '.site-overrides.sqlite3'
    path = os.getenv('OMNISUB_SITE_RULES_DB', default)
    Path(path).parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    con = sqlite3.connect(path, timeout=5, isolation_level=None)
    con.row_factory = sqlite3.Row
    try:
        con.execute('CREATE TABLE IF NOT EXISTS overlays (id TEXT, version INTEGER, rules TEXT NOT NULL, at INTEGER NOT NULL, action TEXT NOT NULL, PRIMARY KEY(id,version))')
        con.execute('BEGIN IMMEDIATE' if write else 'BEGIN')
        yield con
        con.commit()
    except BaseException:
        con.rollback()
        raise
    finally: con.close()

def partition(profile):
    """Freeze original ordering through the last mandatory Google/fixed-node rule."""
    cfg = profile['config']
    groups = [g['name'] for g in cfg['proxy-groups']]
    allowed = set(groups) | {'DIRECT', 'REJECT'}
    rules = cfg['rules']
    end = 0
    try:
        from site_egress import _PREFIX
    except ImportError:
        _PREFIX = ()
    if _PREFIX and rules[:len(_PREFIX)] == list(_PREFIX):
        end = len(_PREFIX)
    for index, line in enumerate(rules[:-1]):
        parts = line.split(',')
        if GOOGLE.search(parts[1]) or parts[2] not in allowed:
            end = max(end, index + 1)
    return rules[:end], rules[end:], rules[-1], groups

def source(rules):
    entries=[]
    for line in rules:
        parts=line.split(',')
        entries.append(dict(rule='FINAL' if parts[0]=='MATCH' else ','.join(parts[:2]+parts[3:]),group=parts[1] if parts[0]=='MATCH' else parts[2]))
    return yaml.safe_dump({'custom': {'rulesets': entries}}, allow_unicode=True, sort_keys=False)

def parse(text, profile, loader, validate):
    need(isinstance(text, str) and len(text.encode()) <= 65536, '业务规则 YAML 最多 64 KiB。')
    try: doc = yaml.load(text, Loader=loader)
    except Exception:
        raise OverlayError('业务规则 YAML 格式无效。') from None
    need(isinstance(doc,dict) and set(doc)=={'custom'} and isinstance(doc['custom'],dict) and set(doc['custom'])=={'rulesets'}, '业务规则只能包含 custom.rulesets，不接受代理配置。')
    entries=doc['custom']['rulesets']
    need(isinstance(entries,list) and 1<=len(entries)<=2049, '业务规则最多 2048 条并以 FINAL 结尾。')
    _, _, _, groups = partition(profile)
    rules=[]
    for index,entry in enumerate(entries):
        need(isinstance(entry,dict) and set(entry)=={'rule','group'} and isinstance(entry['rule'],str) and isinstance(entry['group'],str), '业务规则仅支持 rule 与 group。')
        parts=entry['rule'].split(',');policy=entry['group']
        need(policy in set(groups)|{'DIRECT','REJECT'}, '业务规则只能引用原配置已有策略组或 DIRECT、REJECT。')
        if parts[0] in ('FINAL','MATCH'):
            need(len(parts)==1 and index==len(entries)-1, 'FINAL 必须是最后一条规则。')
            rules.append('MATCH,'+policy)
            continue
        need(index<len(entries)-1 and len(parts) in (2,3) and parts[0] in ('DOMAIN','DOMAIN-SUFFIX','DOMAIN-KEYWORD','IP-CIDR','IP-CIDR6','IP-ASN','RULE-SET','GEOIP','GEOSITE'), '业务规则类型无效或缺少末尾 FINAL。')
        need(len(entry['rule'])<=1024 and not GOOGLE.search(parts[1]), '业务规则无效或涉及 Google 强制规则。')
        rules.append(','.join(parts[:2]+[policy]+parts[2:]))
    candidate = apply(profile, rules)
    try: validate(candidate)
    except ValueError:
        raise OverlayError('业务规则格式或引用无效。') from None
    return rules

def apply(profile, rules):
    result = copy.deepcopy(profile)
    prefix, _, final, _ = partition(profile)
    result['config']['rules'] = prefix + list(rules)
    return result

def state(key, profile, detail=False):
    with db() as con:
        rows = con.execute('SELECT * FROM overlays WHERE id=? ORDER BY version DESC'+('' if detail else ' LIMIT 1'), (key,)).fetchall()
    version = rows[0]['version'] if rows else 0
    _, original, _, groups = partition(profile)
    rules = json.loads(rows[0]['rules']) if rows else original
    result = dict(version=version, revision=version, ref=f'{key}@{version}' if version else key)
    if detail:
        prefix, _, final, _ = partition(profile)
        result.update(template_yaml=source(rules), editable_groups=groups, protected_rules=prefix,
                      protected_fallback=final, editable=True, history=[dict(version=r['version'],at=r['at'],action=r['action'],template_yaml=source(json.loads(r['rules']))) for r in rows])
    return result

def publish(key, profile, revision, text, action, loader, validate):
    need(type(revision) is int, '请提供当前修订。', 409)
    need(action in ('publish','restore'), '部署模板仅支持保存业务规则或恢复部署规则。')
    rules = partition(profile)[1] if action == 'restore' else parse(text, profile, loader, validate)
    with db(True) as con:
        latest = con.execute('SELECT max(version) FROM overlays WHERE id=?', (key,)).fetchone()[0] or 0
        need(revision == latest, '其他窗口已修改，请重新加载后再保存。', 409)
        need(latest < 99999999, '规则版本已达上限。')
        con.execute('INSERT INTO overlays VALUES(?,?,?,?,?)', (key,latest+1,json.dumps(rules,ensure_ascii=False),int(time.time()),action))

def resolve(ref, load):
    key, version = split(ref)
    profile = load(key)
    if version is None: return profile
    with db() as con:
        row = con.execute('SELECT rules FROM overlays WHERE id=? AND version=?', (key,version)).fetchone()
    need(row, '站点规则版本不存在。', 404)
    return apply(profile, json.loads(row[0]))

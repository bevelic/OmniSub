"""Immutable deployment-owned output profiles. No request-controlled filesystem paths."""
import copy
from functools import lru_cache
import stat
import private_profile
import site_egress
from site_egress import us_route_role
import hashlib
import ipaddress
import json
import os
import re
from pathlib import Path
from urllib.parse import urlsplit

import yaml

MAX_BYTES = 262144
REF = re.compile(r'site-[a-f0-9]{24}')


def require(ok, message='站点输出模板格式无效。'):
    if not ok:
        raise ValueError(message)


def name(value):
    require(isinstance(value, str) and 0 < len(value) <= 100 and value == value.strip()
            and not any(ord(c) < 32 or c in ',\r\n' for c in value))
    return value


def https(value):
    require(isinstance(value, str) and len(value) <= 2048)
    try:
        p = urlsplit(value)
        require(p.scheme == 'https' and p.hostname and not p.username and not p.password
                and not p.fragment and not any(c.isspace() for c in value))
        p.port
    except (ValueError, TypeError):
        raise ValueError('模板中的 HTTPS 地址无效。') from None


def rule_parts(line, providers):
    require(isinstance(line, str) and len(line) <= 1024)
    p = line.split(',')
    require(all(x and x == x.strip() for x in p))
    kind = p[0]
    if kind == 'MATCH':
        require(len(p) == 2)
        return p, 1
    require(len(p) in (3, 4))
    require(kind in ('DOMAIN', 'DOMAIN-SUFFIX', 'IP-CIDR', 'IP-CIDR6', 'RULE-SET', 'GEOIP'))
    require(len(p) == 3 or (p[3] == 'no-resolve' and kind in ('IP-CIDR', 'IP-CIDR6', 'GEOIP')))
    if kind in ('IP-CIDR', 'IP-CIDR6'):
        try:
            network = ipaddress.ip_network(p[1], strict=False)
        except ValueError:
            raise ValueError('模板中的 IP 网段无效。') from None
        require(network.version == (6 if kind == 'IP-CIDR6' else 4))
    elif kind == 'RULE-SET':
        require(p[1] in providers, '模板引用了不存在的规则集。')
    elif kind == 'GEOIP':
        require(re.fullmatch(r'[A-Z]{2}|LAN', p[1]) is not None)
    else:
        require(len(p[1]) <= 253 and re.fullmatch(r'[A-Za-z0-9_\-.*]+(?:\.[A-Za-z0-9_\-.*]+)*', p[1]) is not None)
    return p, 2


def _validate(profile):
    require(isinstance(profile, dict) and {'format', 'title', 'targets', 'config'} <= set(profile) <= {'format', 'title', 'targets', 'config','sort_order'})
    require(type(profile['format']) is int and profile['format'] == 1)
    require(type(profile.get('sort_order',0)) is int and 0 <= profile.get('sort_order',0) <= 1000)
    name(profile['title'])
    targets = profile['targets']
    require(isinstance(targets, list) and bool(targets) and len(targets) == len(set(targets))
            and all(t in ('clash', 'stash') for t in targets))
    cfg = profile['config']
    require(isinstance(cfg, dict) and set(cfg) <= {'mode', 'allow-lan', 'mixed-port', 'log-level', 'ipv6', 'proxy-groups', 'rule-providers', 'rules'})
    require(cfg.get('mode') == 'rule')
    for key in ('allow-lan', 'ipv6'):
        require(key not in cfg or type(cfg[key]) is bool)
    require('mixed-port' not in cfg or (type(cfg['mixed-port']) is int and 1 <= cfg['mixed-port'] <= 65535))
    require('log-level' not in cfg or cfg['log-level'] in ('silent', 'error', 'warning', 'info', 'debug'))
    groups = cfg.get('proxy-groups')
    require(isinstance(groups, list) and 1 <= len(groups) <= 64)
    names = []
    for g in groups:
        require(isinstance(g, dict))
        routed=g.get('site-routes') == 'us-egress'
        require(g.get('type') in ('select', 'url-test') or routed and g.get('type')=='fallback')
        allowed = {'name', 'type', 'proxies', 'use'} | ({'url', 'interval', 'tolerance', 'lazy'} if g['type'] in ('url-test','fallback') else set()) | ({'site-routes','expected-status'} if routed else set())
        if routed:
            require(g.get('type')=='fallback' and g.get('proxies')==['REJECT'] and 'use' not in g)
            require(g.get('expected-status','204')=='204')
            require(g.get('lazy') is False, '公开线路回退需启用持续健康检查。')
        require(set(g) <= allowed)
        names.append(name(g.get('name')))
        require(g['name'] not in ('DIRECT', 'REJECT', 'input'))
        require('use' not in g or g['use'] == ['input'])
        proxies = g.get('proxies', [])
        require(isinstance(proxies, list) and len(proxies) <= 64)
        require(all(isinstance(x, str) for x in proxies))
        require(len(proxies) == len(set(proxies)) and (proxies or g.get('use')))
        if g['type'] in ('url-test','fallback'):
            https(g.get('url'))
            require(type(g.get('interval')) is int and 1 <= g['interval'] <= 86400)
            require('tolerance' not in g or (type(g['tolerance']) is int and 0 <= g['tolerance'] <= 10000))
            require('lazy' not in g or type(g['lazy']) is bool)
    require(len(names) == len(set(names)))
    graph = {g['name']: g.get('proxies', []) for g in groups}
    visiting, done = set(), set()
    def visit(n):
        require(n not in visiting, '模板策略组存在循环引用。')
        if n in done:
            return
        visiting.add(n)
        for child in graph[n]:
            require(child in graph or child in ('DIRECT', 'REJECT'), '模板策略组存在悬空引用。')
            if child in graph:
                visit(child)
        visiting.remove(n)
        done.add(n)
    for n in graph:
        visit(n)
    providers = cfg.get('rule-providers', {})
    require(isinstance(providers, dict) and len(providers) <= 64)
    paths = set()
    for key, value in providers.items():
        name(key)
        require(isinstance(value, dict) and set(value) <= {'type', 'behavior', 'url', 'path', 'interval', 'format'})
        require(value.get('type') == 'http' and value.get('behavior') == 'domain')
        https(value.get('url'))
        path = value.get('path')
        require(isinstance(path, str) and re.fullmatch(r'\./ruleset/[A-Za-z0-9_-]+\.(?:yaml|yml|txt)', path) is not None)
        require(path not in paths)
        paths.add(path)
        require(type(value.get('interval')) is int and 1 <= value['interval'] <= 604800)
        require('format' not in value or value['format'] in ('yaml', 'text'))
    rules = cfg.get('rules')
    require(isinstance(rules, list) and 1 <= len(rules) <= 2048)
    for i, line in enumerate(rules):
        p, action = rule_parts(line, providers)
        require((p[0] == 'MATCH') == (i == len(rules) - 1), '模板规则需以唯一 MATCH 结尾。')
        require(p[action] in graph or p[action] in ('DIRECT', 'REJECT'), '模板规则存在悬空策略引用。')
    return profile


def validate(profile):
    try:
        if isinstance(profile,dict) and profile.get('format') == 2:
            return private_profile.validate(profile)
        return _validate(profile)
    except (TypeError, KeyError, RecursionError, OverflowError):
        raise ValueError("站点输出模板格式无效。") from None


def _root():
    value = os.environ.get('OMNISUB_SITE_PROFILES')
    return Path(value) if value else None


def load(ref):
    require(isinstance(ref, str) and REF.fullmatch(ref), '站点输出模板引用无效。')
    root = _root()
    require(root is not None, '站点输出模板不存在。')
    try:
        path = root / (ref + '.json')
        require(not path.is_symlink(), '站点输出模板文件无效。')
        st = path.stat()
        require(stat.S_ISREG(st.st_mode), '站点输出模板文件无效。')
        require(st.st_size <= MAX_BYTES, '站点输出模板过大。')
        identity=(st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)
        policy=site_egress.key()
        return _enforced(path, ref, identity, policy) if policy else _read(path, ref, identity)
    except (OSError, UnicodeError, RecursionError, json.JSONDecodeError):
        raise ValueError('站点输出模板不存在或内容无效。') from None


@lru_cache(maxsize=32)
def _read(path, ref, file_identity):
    # Every lookup stats the deployment-owned file. Replacement invalidates the cached parse.
    with path.open('rb') as stream:
        raw = stream.read(MAX_BYTES + 1)
    require(len(raw) <= MAX_BYTES, '站点输出模板过大。')
    require(hashlib.sha256(raw).hexdigest()[:24] == ref[5:], '站点输出模板版本校验失败。')
    def pairs(rows):
        result = {}
        for k, v in rows:
            require(k not in result)
            result[k] = v
        return result
    return validate(json.loads(raw, object_pairs_hook=pairs))


@lru_cache(maxsize=32)
def _enforced(path, ref, identity, policy):
    return validate(site_egress.install(_read(path, ref, identity),policy))

def catalog():
    root = _root()
    if root is None or not root.is_dir():
        return []
    try:
        refs = sorted(p.stem for p in root.glob('site-*.json') if REF.fullmatch(p.stem))
        result = []
        for ref in refs:
            p = load(ref)
            result.append({'id': ref, 'title': p['title'], 'targets': p['targets'], 'format': p['format'], **{k:p[k] for k in ('sort_order','locked') if k in p}})
        return result
    except OSError:
        raise ValueError('站点输出模板目录不可用。') from None


def summarize(profile):
    validate(profile)
    return list(profile['config']['rules'])


def has_site_routes(profile):
    return any(group.get('site-routes')=='us-egress' for group in profile.get('config',{}).get('proxy-groups',[]))


def route_fixtures(client):
    # The provider is configured by deployment, never by a request.
    import site_egress as route
    roles,_=route.registry(route.key())
    configured=os.environ.get('OMNISUB_ROUTE_DONORS','').split(',')
    require(len(configured)==2,'专用线路来源未设置。')
    donor=load(configured[1 if client=='stash' else 0])
    require(donor.get('locked') and donor['targets']==[client],'专用线路来源无效。')
    fixture=[copy.deepcopy(n) for n in donor['config']['proxies'] if roles.get(route.endpoint(n)) in ('CN2','HK-US')]
    require(fixture and all(not n.get('dialer-proxy') for n in fixture),'专用线路无效。')
    return fixture


def render(profile, raw, *, original_names=None, client=None, unlock_routes=False):
    if profile.get('format') == 2:
        return private_profile.render(profile,raw,original_names=original_names)
    validate(profile)
    require(isinstance(raw, (str, bytes)) and len(raw) <= 3000000, '转换结果过大或格式无效。')
    try:
        doc = yaml.safe_load(raw)
    except (yaml.YAMLError, ValueError, UnicodeError, RecursionError):
        raise ValueError('转换结果格式无效。') from None
    require(isinstance(doc, dict) and not doc.get('proxy-providers'), '输出模板需要已展开的节点。')
    nodes = doc.get('proxies')
    require(isinstance(nodes, list) and 1 <= len(nodes) <= 4096, '转换结果没有可用节点或节点过多。')
    node_names = []
    for node in nodes:
        require(isinstance(node, dict) and isinstance(node.get('type'), str), '转换节点格式无效。')
        label = node.get('name')
        require(isinstance(label,str) and bool(label.strip()) and len(label)<=512
                and not any(ord(ch)<32 or ord(ch)==127 for ch in label), '转换节点名称无效。')
        node_names.append(label)
    require(len(node_names) == len(set(node_names)) and not {'DIRECT', 'REJECT'} & set(node_names), '转换节点名称存在冲突。')
    if original_names is not None:
        require(isinstance(original_names,dict) and set(original_names)==set(node_names), '无法完整核对改名前名称，已停止公开线路筛选。')
        require(all(isinstance(value,str) and 0<len(value)<=512 and not any(ord(char)<32 or ord(char)==127 for char in value) for value in original_names.values()), '改名前名称无效，已停止公开线路筛选。')
    cfg = copy.deepcopy(profile['config'])
    used = set(node_names) | {g['name'] for g in cfg['proxy-groups']} | {'DIRECT', 'REJECT'}
    mapping = {}
    for g in cfg['proxy-groups']:
        old = g['name']
        new = old
        if old in node_names:
            for i in range(1, 10000):
                candidate = old[:85] + ' (组' + str(i) + ')'
                if candidate not in used:
                    new = candidate
                    break
            require(new != old, '无法分配无冲突的策略组名称。')
        mapping[old] = new
        used.add(new)
    cfg['proxies'] = copy.deepcopy(nodes)
    dedicated=route_fixtures(client) if unlock_routes else []
    if dedicated:
        known={site_egress.endpoint(n) for n in nodes}
        dedicated=[n for n in dedicated if site_egress.endpoint(n) not in known]
        for n in dedicated:
            label=n['name'];suffix=1
            while label in used:
                suffix+=1;label=n['name']+' ('+str(suffix)+')'
            n['name']=label;used.add(label)
        cfg['proxies']=dedicated+cfg['proxies']
    for g in cfg['proxy-groups']:
        g['name'] = mapping[g['name']]
        refs = [mapping.get(x, x) for x in g.get('proxies', [])]
        if g.pop('site-routes',None) == 'us-egress':
            refs=site_egress.members(dedicated,nodes,original_names)
            if client=='stash' or profile['targets']==['stash']:
                g['proxies']=refs;site_egress.tune_stash(g,cfg['proxies']);refs=g['proxies']
        elif g.pop('use', None):
            refs.extend(node_names)
        require(bool(refs), '策略组没有可用成员。')
        g['proxies'] = refs
    lines = []
    for line in cfg['rules']:
        p, action = rule_parts(line, cfg.get('rule-providers', {}))
        p[action] = mapping.get(p[action], p[action])
        lines.append(','.join(p))
    cfg['rules'] = lines
    try:
        output = yaml.safe_dump(cfg, allow_unicode=True, sort_keys=False).encode()
    except (yaml.YAMLError, ValueError, RecursionError):
        raise ValueError('转换结果无法生成配置。') from None
    require(len(output) <= 3000000, '转换结果过大。')
    return output

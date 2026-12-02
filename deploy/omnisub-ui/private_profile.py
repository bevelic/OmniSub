"""Pure rendering of reviewed, immutable restricted profiles; no file or network access."""
import copy
import ipaddress
import re
from urllib.parse import urlsplit
import yaml
import site_egress

ERROR = '受限模板格式或节点无效。'
RESERVED = {'DIRECT', 'REJECT', 'REJECT-DROP', 'PASS', 'COMPATIBLE', 'GLOBAL', 'input'}


def need(ok, message=ERROR):
    if not ok:
        raise ValueError(message)


def name(value):
    need(isinstance(value, str) and 0 < len(value) <= 128 and value == value.strip()
         and not any(ord(c) < 32 or c in ',\r\n' for c in value))
    return value


def https(value):
    need(isinstance(value, str) and len(value) <= 2048)
    try:
        url = urlsplit(value)
        need(url.scheme == 'https' and url.hostname and not url.username and not url.password
             and not url.fragment and not any(c.isspace() for c in value))
        url.port
    except (TypeError, ValueError):
        raise ValueError(ERROR) from None


def marker_expression(expression):
    flags = re.match(r'^(?:\(\?[aiLmsux]+\))*', expression).group()
    return expression[len(flags):].startswith(('^🔒', '^(?!🔒)', '^[^🔒]'))


class TemplatePattern:
    def __init__(self, expression):
        self.compiled = re.compile(expression)
        self.marker_family = marker_expression(expression)

    def search(self, label):
        # Keep complete residual expressions, including whitespace and region
        # constraints. This projection is used for matching only, never output.
        if self.marker_family and '🔒' in label and not label.startswith('🔒'):
            label = '🔒 ' + label
        return self.compiled.search(label)


def has_marker_filter(group):
    return any(marker_expression(fragment)
               for key in ('filter', 'exclude-filter')
               for fragment in group.get(key, '').split('`'))


def pattern(value):
    need(isinstance(value,str) and len(value) <= 512)
    fragments=value.split('`')
    need(len(fragments)<=16, '模板过滤表达式过多。')
    try:
        return tuple(TemplatePattern(fragment) for fragment in fragments)
    except re.error:
        raise ValueError('模板过滤表达式无效。') from None


def nodes(value):
    need(isinstance(value,list) and len(value) <= 512)
    names = set()
    for node in value:
        need(isinstance(node,dict))
        key = name(node.get('name'))
        need(key not in RESERVED and key not in names, '节点名称重复或使用保留名称。')
        names.add(key)
        need(isinstance(node.get('type'),str) and isinstance(node.get('server'),str)
             and type(node.get('port')) is int and 1 <= node['port'] <= 65535)
    return names


def _validate(profile):
    need(isinstance(profile,dict) and set(profile) == {'format','title','targets','locked','sort_order','config'})
    need(type(profile['format']) is int and profile['format'] == 2 and profile['locked'] is True
         and profile['targets'] in (['clash'],['stash']) and type(profile['sort_order']) is int)
    name(profile['title'])
    cfg = profile['config']
    need(isinstance(cfg,dict) and set(cfg) <= {'mode','allow-lan','mixed-port','port','socks-port','log-level','ipv6','proxies','proxy-groups','rule-providers','rules','find-process-mode','geodata-mode','dns','unified-delay','tcp-concurrent','profile','geox-url','geo-auto-update','geo-update-interval','sniffer','tun','hosts','keep-alive-idle','keep-alive-interval','experimental'})
    need(cfg.get('mode','rule') == 'rule')
    for key in ('allow-lan','ipv6'):
        need(key not in cfg or type(cfg[key]) is bool)
    for key in ('mixed-port','port','socks-port'):
        need(key not in cfg or type(cfg[key]) is int and 1 <= cfg[key] <= 65535)
    need('log-level' not in cfg or cfg['log-level'] in ('silent','error','warning','info','debug'))
    # Reviewed device-neutral settings cannot smuggle management endpoints or providers.
    forbidden = {'external-controller','external-controller-tls','external-controller-unix','external-ui','external-ui-url','secret','authentication','script','scripts','proxy-providers','password','token','authorization'}
    def settings(value, depth=0):
        need(depth <= 16)
        if isinstance(value,dict):
            need(all(isinstance(key,str) and key.lower() not in forbidden for key in value))
            for child in value.values(): settings(child,depth+1)
        elif isinstance(value,list):
            need(len(value) <= 4096)
            for child in value: settings(child,depth+1)
        else: need(value is None or isinstance(value,(str,int,float,bool)))
    for key,value in cfg.items():
        if key not in ('proxies','proxy-groups','rule-providers','rules'): settings(value)
    fixed = nodes(cfg.get('proxies',[]))
    groups = cfg.get('proxy-groups')
    need(isinstance(groups,list) and 0 < len(groups) <= 128)
    graph = {}
    for group in groups:
        need(isinstance(group,dict) and set(group) <= {'name','type','proxies','use','filter','exclude-filter','url','interval','tolerance','lazy','timeout','max-failed-times','expected-status','strategy','disable-udp','hidden','icon','empty-fallback','site-routes'})
        if 'site-routes' in group:
            need(group['site-routes']=='us-egress' and group.get('type')=='fallback' and group.get('proxies')==['REJECT'] and not group.get('use'))
        key = name(group.get('name'))
        need(key not in RESERVED and key not in graph and key not in fixed, '固定节点与策略组名称冲突。')
        need(group.get('type') in ('select','url-test','fallback','load-balance','relay'))
        need('use' not in group or group['use'] == ['input'])
        refs = group.get('proxies',[])
        need(isinstance(refs,list) and len(refs) <= 128 and all(isinstance(x,str) for x in refs)
             and len(refs) == len(set(refs)) and (refs or group.get('use')))
        for field in ('filter','exclude-filter'):
            if field in group: pattern(group[field])
        if 'url' in group: https(group['url'])
        need('empty-fallback' not in group or group['empty-fallback'] in ('DIRECT','REJECT','REJECT-DROP'))
        for field in ('interval','tolerance','timeout','max-failed-times'):
            need(field not in group or type(group[field]) is int and 0 <= group[field] <= 604800)
        for field in ('lazy','disable-udp','hidden'):
            need(field not in group or type(group[field]) is bool)
        if 'icon' in group: https(group['icon'])
        need('strategy' not in group or group['strategy'] in ('consistent-hashing','round-robin','sticky-sessions'))
        need('expected-status' not in group or isinstance(group['expected-status'],(str,int)))
        graph[key] = refs
    for node in cfg.get('proxies',[]):
        if 'dialer-proxy' in node:
            need(isinstance(node['dialer-proxy'],str))
        graph[node['name']] = [node['dialer-proxy']] if 'dialer-proxy' in node else []
    visiting, done = set(), set()
    def visit(key):
        need(key not in visiting,'模板策略组存在循环引用。')
        if key in done: return
        visiting.add(key)
        for ref in graph[key]:
            need(ref in graph or ref in fixed or ref in ('DIRECT','REJECT','REJECT-DROP'), '模板策略组存在悬空引用。')
            if ref in graph: visit(ref)
        visiting.remove(key)
        done.add(key)
    for key in graph: visit(key)
    providers = cfg.get('rule-providers',{})
    need(isinstance(providers,dict) and len(providers) <= 128)
    paths = set()
    for key, provider in providers.items():
        name(key)
        need(isinstance(provider,dict) and set(provider) <= {'name','type','behavior','format','url','path','interval','proxy'})
        need('proxy' not in provider or provider['proxy'] in graph or provider['proxy']=='DIRECT')
        need(provider.get('type', 'http' if profile['targets']==['stash'] else '') == 'http' and provider.get('behavior') in ('domain','ipcidr','classical'))
        need('format' not in provider or provider['format'] in ('yaml','text','mrs'))
        if provider.get('type','http') == 'http':
            https(provider.get('url'))
            need('payload' not in provider)
            path = provider.get('path')
            need(isinstance(path,str) and re.fullmatch(r'\./ruleset/[A-Za-z0-9_.-]+',path) and '..' not in path[2:] and path not in paths)
            paths.add(path)
            need(type(provider.get('interval')) is int and 1 <= provider['interval'] <= 604800)
    rules = cfg.get('rules')
    need(isinstance(rules,list) and 0 < len(rules) <= 4096)
    for index, line in enumerate(rules):
        need(isinstance(line,str) and len(line) <= 1024)
        parts = line.split(',')
        need(all(x and x == x.strip() for x in parts))
        kind = parts[0]
        need((kind == 'MATCH') == (index == len(rules)-1),'模板规则需以唯一 MATCH 结尾。')
        if kind == 'MATCH':
            need(len(parts) == 2)
            policy = parts[1]
        else:
            need(kind in ('DOMAIN','DOMAIN-SUFFIX','DOMAIN-KEYWORD','IP-CIDR','IP-CIDR6','IP-ASN','RULE-SET','GEOIP','GEOSITE'))
            need(len(parts) in (3,4))
            need(len(parts) == 3 or parts[3] == 'no-resolve' and kind in ('IP-CIDR','IP-CIDR6','IP-ASN','RULE-SET','GEOIP'))
            policy = parts[2]
            if kind == 'RULE-SET': need(parts[1] in providers,'模板引用了不存在的规则集。')
            elif kind.startswith('IP-CIDR'):
                network = ipaddress.ip_network(parts[1],strict=False)
                need(network.version == (6 if kind == 'IP-CIDR6' else 4))
            elif kind == 'IP-ASN': need(parts[1].isascii() and parts[1].isdigit() and 0 < int(parts[1]) <= 4294967295)
            else: need(re.fullmatch(r'[A-Za-z0-9_.*:@!\-]+',parts[1]) is not None)
        need(policy in graph or policy in fixed or policy in ('DIRECT','REJECT','REJECT-DROP'),'模板规则存在悬空策略引用。')
    return profile


def validate(profile):
    try:
        return _validate(profile)
    except (KeyError,TypeError,RecursionError,OverflowError):
        raise ValueError(ERROR) from None
    except ValueError as error:
        # Only our fixed messages may escape: ipaddress errors include raw values.
        if str(error) in (ERROR,'节点名称重复或使用保留名称。','固定节点与策略组名称冲突。','模板过滤表达式无效。','模板过滤表达式过多。','模板策略组存在循环引用。','模板策略组存在悬空引用。','模板规则需以唯一 MATCH 结尾。','模板引用了不存在的规则集。','模板规则存在悬空策略引用。'):
            raise
        raise ValueError(ERROR) from None


def render(profile,raw,original_names=None):
    validate(profile)
    need(isinstance(raw,(str,bytes)) and len(raw) <= 3000000)
    try:
        document = yaml.safe_load(raw)
    except (yaml.YAMLError,UnicodeError):
        raise ValueError('来源节点格式无效。') from None
    need(isinstance(document,dict) and not document.get('proxy-providers'))
    incoming = document.get('proxies')
    incoming_names = nodes(incoming)
    need(incoming_names,'来源没有可用节点。')
    result = copy.deepcopy(profile['config'])
    fixed = result.get('proxies',[])
    fixed_names = {node['name'] for node in fixed}
    group_names = {group['name'] for group in result['proxy-groups']}
    need(not incoming_names & (fixed_names | group_names),'输入节点与固定节点或策略组名称冲突，请重命名后重试。')
    incoming_graph = {}
    for node in incoming:
        dialer = node.get('dialer-proxy')
        need(dialer is None or isinstance(dialer,str) and dialer in incoming_names | fixed_names | group_names | {'DIRECT'}, '输入节点存在悬空策略引用。')
        incoming_graph[node['name']] = dialer
    for key in incoming_graph:
        seen = set()
        while key in incoming_graph:
            need(key not in seen, '输入节点存在循环引用。')
            seen.add(key)
            key = incoming_graph[key]
    if original_names is not None:
        need(isinstance(original_names,dict) and set(original_names) == incoming_names,
             '无法完整核对改名前名称，已停止生成以保留模板分组。')
        for original in original_names.values():
            need(isinstance(original,str) and 0 < len(original) <= 512 and not any(ord(c)<32 or ord(c)==127 for c in original),
                 '改名前名称无效，无法安全匹配模板分组。')
    routed=any(g.get('site-routes') for g in result['proxy-groups'])
    marker_expansion = (any('🔒' in n['name'][1:] for n in incoming)
                        and any(g.get('use') and has_marker_filter(g) for g in result['proxy-groups']))
    if profile['targets'] == ['clash'] and original_names is None and not routed and not marker_expansion:
        result['proxy-providers'] = {'input':{'type':'inline','payload':copy.deepcopy(incoming)}}
    else:
        result['proxies'] = fixed + copy.deepcopy(incoming)
        for group in result['proxy-groups']:
            if group.pop('site-routes',None)=='us-egress':
                group['proxies']=site_egress.members(fixed,incoming,original_names)
                if profile['targets']==['stash']:site_egress.tune_stash(group,result['proxies'])
            elif group.pop('use',None):
                include = pattern(group.pop('filter',''))
                exclude = pattern(group.pop('exclude-filter')) if 'exclude-filter' in group else ()
                source_name=lambda label:(original_names or {}).get(label,label)
                explicit=group.get('proxies',[])
                imported=[]
                # Mihomo GroupBase.GetProxies visits filter fragments first, then
                # provider nodes, and keeps the first occurrence of each name.
                for expression in include:
                    imported.extend(node['name'] for node in incoming if expression.search(source_name(node['name'])))
                assembled=list(dict.fromkeys(explicit+imported))
                if explicit and len(include)>1:
                    ordered=[label for expression in include for label in assembled if expression.search(source_name(label))]
                    assembled=list(dict.fromkeys(ordered+assembled))
                candidates=[label for label in assembled if label!='REJECT' and not any(expression.search(source_name(label)) for expression in exclude)]
                group['proxies']=candidates or ['REJECT']
    output = yaml.safe_dump(result,allow_unicode=True,sort_keys=False).encode()
    need(len(output) <= 3000000,'转换结果过大。')
    return output

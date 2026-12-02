"""Narrow export-only workaround for implicit fingerprint on YAML TCP Trojan.

Call after source identity/preview processing, immediately before engine export.
Unsupported fields and encodings always retain the original YAML path.
"""
import base64
import binascii
import ipaddress
import re
from urllib.parse import quote

import yaml

PREFIX = 'data:text/plain;base64,'
MAX_BYTES = 4_000_000  # Base64 envelope for the gateway's 3 MB output ceiling.
MAX_NODES = 512
FIELDS = {'type', 'name', 'server', 'password', 'port', 'sni', 'network'}


def _host(value):
    if not isinstance(value, str) or not value or len(value) > 253:
        return False
    try:
        ipaddress.ip_address(value)
        return '%' not in value
    except ValueError:
        # Numeric dotted strings must be real IPv4 addresses, not ambiguous hosts.
        if re.fullmatch(r'[0-9.]+', value):
            return False
        return all(re.fullmatch(r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?', label)
                   for label in value.split('.'))


def _uri(node):
    if not isinstance(node, dict) or not set(node) <= FIELDS or node.get('type') != 'trojan':
        return None
    if node.get('network', 'tcp') != 'tcp':
        return None
    if not (isinstance(node.get('password'), str)
            and re.fullmatch(r'[A-Za-z0-9._~-]{1,4096}', node['password'])):
        return None
    if not _host(node.get('server')) or ('sni' in node and not _host(node['sni'])):
        return None
    if type(node.get('port')) is not int or not 1 <= node['port'] <= 65535:
        return None
    label = node.get('name')
    if not isinstance(label, str) or not label or len(label.encode('utf-8')) > 4096 or any(ord(c) < 32 or ord(c) == 127 for c in label):
        return None
    server = node['server']
    if ':' in server:
        server = '[' + server + ']'
    query = '?sni=' + quote(node['sni'], safe='') if 'sni' in node else ''
    return 'trojan://' + node['password'] + '@' + server + ':' + str(node['port']) + query + '#' + quote(label, safe='')


def _part(part):
    if not part.startswith(PREFIX):
        return [part]
    try:
        text = base64.b64decode(part[len(PREFIX):], validate=True).decode('utf-8')
        if any(isinstance(t, (yaml.tokens.AnchorToken, yaml.tokens.AliasToken)) for t in yaml.scan(text)):
            return [part]
        doc = yaml.safe_load(text)
        if not isinstance(doc, dict) or set(doc) != {'proxies'} or not isinstance(doc['proxies'], list):
            return [part]
        nodes = doc['proxies']
        if not 0 < len(nodes) <= MAX_NODES:
            return [part]
        uris = [_uri(n) for n in nodes]
        if not any(uris):
            return [part]
        result, pending = [], []
        def flush():
            if pending:
                raw = yaml.safe_dump({'proxies': pending}, allow_unicode=True, sort_keys=False).encode('utf-8')
                result.append(PREFIX + base64.b64encode(raw).decode('ascii'))
                pending.clear()
        for node, uri in zip(nodes, uris):
            if uri is None:
                pending.append(node)
            else:
                flush()
                result.append(uri)
        flush()
        return result
    except (ValueError, UnicodeError, TypeError, RecursionError, yaml.YAMLError, binascii.Error):
        return [part]


def for_stash_profile(parts):
    """Return export parts in the original node order, without mutating inputs."""
    if not isinstance(parts, (list, tuple)) or not all(isinstance(p, str) for p in parts):
        raise ValueError('Stash 转换输入格式无效。')
    if len(parts) > MAX_NODES or sum(len(p.encode('utf-8')) for p in parts) > MAX_BYTES:
        raise ValueError('Stash 转换输入过大。')
    output = [row for part in parts for row in _part(part)]
    if len(output) > MAX_NODES or sum(len(p.encode('utf-8')) for p in output) > MAX_BYTES:
        raise ValueError('Stash 转换输入过大。')
    return output

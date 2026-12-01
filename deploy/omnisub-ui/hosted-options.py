#!/usr/bin/env python3
"""Check generated profiles using only synthetic nodes. No feed URLs are logged."""
import argparse
import json
import re
import sys
import time
from urllib.error import HTTPError
from urllib.parse import quote, urlsplit
from urllib.request import Request, urlopen

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('origin')
parser.add_argument('--spacing', type=float, default=0.4)
parser.add_argument('--all-templates', action='store_true')
args = parser.parse_args()
origin = args.origin.rstrip('/')
assert urlsplit(origin).scheme in {'https', 'http'}
last = 0
failures = []
passed = []
def request(path, doc=None):
    global last
    assert path.startswith('/') and not path.startswith('//')
    time.sleep(max(0, args.spacing - (time.monotonic() - last)))
    last = time.monotonic()
    req = Request(origin + path, data=None if doc is None else json.dumps(doc).encode(),
                  headers={'Content-Type': 'application/json'})
    try:
        with urlopen(req, timeout=40) as r:
            return r.status, r.headers, r.read()
    except HTTPError as e:
        return e.code, e.headers, e.read(4096)

def node(name):
    return 'trojan://fixture@node.example.com:443?security=tls#' + quote(name)

def make(target='clash', sources=None, count=1, **options):
    status, _, response = request('/api/links', dict(target=target, sources=sources or node('Hong Kong'), **options))
    assert status == 200, 'create HTTP '+str(status)
    doc = json.loads(response)
    assert doc['count'] == count and doc['path'].startswith('/s/')
    status, headers, raw = request(doc['path'])
    assert status == 200, 'feed HTTP '+str(status)
    return raw.decode(), headers

def run(label, test):
    try:
        test()
        passed.append(label)
        print('PASS', label, flush=True)
    except Exception as exc:
        failures.append(label)
        print('FAIL', label, type(exc).__name__, flush=True)

def check_names():
    a, _ = make(sources=node('🇯🇵 Hong Kong'), list=True)
    b, _ = make(sources=node('🇯🇵 Hong Kong'), list=True, options={'remove_emoji': True})
    c, _ = make(list=True, options={'add_emoji': True})
    d, _ = make(sources=node('🇯🇵 Hong Kong'), list=True, options={'emoji': True})
    e, _ = make(sources=node('🇯🇵 Hong Kong'), list=True, options={'emoji': False})
    assert '🇯🇵 Hong Kong' in e and '🇭🇰' not in e
    assert '🇯🇵 Hong Kong' in a and '🇯🇵' not in b and 'Hong Kong' in b
    assert '🇭🇰 Hong Kong' in c and '🇭🇰 Hong Kong' in d and '🇯🇵' not in d

def check_filter():
    pair = node('Hong.Kong A')+'\n'+node('Hong Kong B')+'\n'+node('Paris')
    text, headers = make(sources=pair, options={'include':'HONG','exclude':' Kong B','rename':'Hong.Kong@香港','filename':'我的订阅'})
    assert '香港 A' in text and 'Paris' not in text and 'Hong Kong B' not in text
    assert text.count('香港 A') >= 2, 'missing renamed group reference'
    disposition = headers.get('Content-Disposition', '')
    assert quote('我的订阅.yaml') in disposition

def check_literal():
    pair = node('A.B')+'\n'+node('AXB')
    text, _ = make(sources=pair, count=2, options={'rename':'A.B@literal'})
    assert 'AXB' in text and text.count('literal') >= 2 and 'A.B' not in text

def check_transport():
    for value in (False, True):
        raw, _ = make(list=True, options={'udp':value, 'tfo':value, 'scv':value})
        for key in ('udp','tfo','skip-cert-verify'):
            assert re.search(r'\b'+key+r':\s*'+str(value).lower()+r'\b',raw), key
    row = {'name':'TLS fixture','type':'vmess','server':'vm.example.com','port':443,
           'uuid':'11111111-1111-4111-8111-111111111111','alterId':0,'cipher':'auto','tls':True}
    for value in (False, True):
        txt, _ = make(target='surge', sources=json.dumps({'proxies':[row]}), options={'tls13':value})
        assert re.search(r'tls13\s*=\s*'+str(value).lower(), txt, re.I)

def rules(target):
    # SS is representable in every full profile, including older targets.
    src = 'ss://YWVzLTEyOC1nY206c3ludGhldGlj@ss.example.com:443#Fixture'
    a, _ = make(target,sources=src,template='default')
    b, _ = make(target,sources=src,template='direct')
    c, _ = make(target,sources=src,template='lan')
    if target == 'singbox':
        ar,br,cr = [json.loads(x)['route'] for x in (a,b,c)]
        assert ar['final'] == cr['final'] == 'Proxy' and br['final']=='DIRECT'
        nets = {n for r in cr['rules'] if r.get('outbound')=='DIRECT' for n in r.get('ip_cidr',[])}
        assert {'10.0.0.0/8','192.168.0.0/16','fc00::/7','fe80::/10'} <= nets
    else:
        assert re.search(r'(MATCH|FINAL),Proxy',a,re.I) and re.search(r'(MATCH|FINAL),DIRECT',b,re.I)
        assert re.search(r'(MATCH|FINAL),Proxy',c,re.I)
        for prefix in ('10.0.0.0/8','fc00::/7'):
            assert re.search(re.escape(prefix)+r',DIRECT',c,re.I)

def no_template():
    status,_,_=request('/api/links',dict(target='clash',sources=node('label'),list=True,template='lan'))
    assert status==422

_,_,raw=request('/healthz?capabilities=1')
caps=json.loads(raw)
run('add/remove Emoji and unchanged default',check_names)
run('filters, renamed group references and UTF-8 filename',check_filter)
run('literal rename including punctuation',check_literal)
run('transport flags on and off',check_transport)
run('no routing template on node list',no_template)
formats=next(x['targets'] for x in caps['templates'] if x['id']=='lan')
for t in (formats if args.all_templates else ('clash','singbox')):
    run('routing policies '+t, lambda t=t:rules(t))
print(f'RESULT {len(passed)} passed; {len(failures)} failed')
sys.exit(bool(failures))

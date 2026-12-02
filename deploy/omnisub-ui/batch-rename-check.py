#!/usr/bin/env python3
"""Verify sample preview, conversion and feed refresh using synthetic names and nodes only."""
import argparse
import base64
import json
import sys
from urllib.error import HTTPError
from urllib.parse import quote, urlsplit
from urllib.request import Request, urlopen

ap = argparse.ArgumentParser(description=__doc__)
ap.add_argument('origin')
args = ap.parse_args()
origin = args.origin.rstrip('/')
assert urlsplit(origin).scheme in {'http', 'https'}
names = ['🇩🇪 [DE-01]Vless|Ciallo|x1', '🇩🇪 [DE-03]Vless|Ciallo|x1', 'Other']
wanted = ['🇩🇪 德国 01', '🇩🇪 德国 03', 'Other']
region = {'mode': 'region'}
regex = {'mode': 'regex', 'find': r'^(🇩🇪)\s*\[DE-([0-9]+)\].*$', 'replace': '$1 德国 $2'}

def fetch(path, body=None):
    assert path.startswith('/') and not path.startswith('//')
    req = Request(origin + path, data=None if body is None else json.dumps(body).encode(),
                  headers={'Content-Type': 'application/json'})
    try:
        with urlopen(req, timeout=25) as r:
            return r.status, r.read()
    except HTTPError as e:
        return e.code, e.read(4096)

def api(payload):
    code, raw = fetch('/api/links', payload)
    if code != 200:
        raise AssertionError('HTTP '+str(code)+': '+str(json.loads(raw).get('error','')))
    return json.loads(raw)

def b64(src):
    return base64.urlsafe_b64encode(src.encode()).decode().rstrip('=')

def ss(name, index):
    return 'ss://'+b64('aes-128-gcm:fixture')+f'@s{index}.example.com:443#'+quote(name)

def render(src, target, rule):
    doc = api({'target':target,'sources':src,'options':{'rename_rule':rule}})
    assert doc['count']==3
    code,raw=fetch(doc['path'])
    assert code==200
    return raw.decode()

def test():
    code,raw=fetch('/healthz?capabilities=1')
    assert code==200 and 'rename_rule' in json.loads(raw)['options']
    for rule in (region,regex):
        rows=api({'action':'preview_rename','rule':rule,'names':names})['rows']
        assert [(r['before'],r['after'],r['matched']) for r in rows]==list(zip(names,wanted,(True,True,False)))
    names_with_duplicates=['[DE-01] first','[DE-01] second']
    status,raw=fetch('/api/links',{'action':'preview_rename','rule':region,'names':names_with_duplicates})
    assert status==422 and '重复' in json.loads(raw)['error']
    original_duplicates=['Unchanged','Unchanged','[US-007] test']
    rows=api({'action':'preview_rename','rule':region,'names':original_duplicates})['rows']
    assert [r['after'] for r in rows]==['Unchanged','Unchanged','🇺🇸 美国 007']
    for f in ({'mode':'regex','find':'([','replace':'x'},
              {'mode':'regex','find':'(DE)','replace':'$2'}):
        assert fetch('/api/links',{'action':'preview_rename','rule':f,'names':names})[0]==422
    literal={'mode':'literal','find':'Vless|Ciallo','replace':'线路'}
    assert '线路|x1' in api({'action':'preview_rename','rule':literal,'names':names})['rows'][0]['after']
    print('PASS presets, captures, unmatched names, literal pipe and validation',flush=True)
    uri='\n'.join(ss(name,i) for i,name in enumerate(names))
    yaml_src=json.dumps({'proxies':[{'type':'ss','name':n,'server':f's{i}.example.com','port':443,
                         'cipher':'aes-128-gcm','password':'fixture'} for i,n in enumerate(names)]},ensure_ascii=False)
    for src,rule in ((uri,region),(yaml_src,regex)):
        result=render(src,'singbox',rule)
        out=json.loads(result)['outbounds']
        assert [n['tag'] for n in out if n.get('server')]==wanted
        assert any(all(n in g.get('outbounds',[]) for n in wanted) for g in out if g['type']=='selector')
    print('PASS actual refreshed URI/YAML feeds, numbering and group references',flush=True)

if __name__=='__main__':
    try: test()
    except HTTPError as e: sys.exit(f'HTTP status {e.code}')

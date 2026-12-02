"""Build a deployment-only registry from operator-verified, local node records."""
import argparse
import json
import os
from pathlib import Path
import tempfile
from urllib.parse import urlsplit

from site_egress import endpoint, ROLES


def build(records, probe_url):
    u=urlsplit(probe_url)
    if u.scheme!='https' or not u.hostname or u.username or u.password or u.fragment or u.path!='/healthz' or u.query!='egress=us':
        raise ValueError('Invalid public HTTPS country probe')
    result={}
    for record in records:
        role=record.get('role');node=record.get('node')
        if role not in (*ROLES,'EXCLUDE') or not isinstance(node,dict) or not all(node.get(k) for k in ('server','port','type')):
            raise ValueError('Invalid endpoint record')
        if role!='EXCLUDE' and (record.get('country')!='US' or record.get('google_status')!=204 or node.get('dialer-proxy')):
            raise ValueError('Missing direct US exit and Google reachability evidence')
        key=endpoint(node)
        if result.setdefault(key,role)!=role:raise ValueError('Conflicting roles for the same endpoint')
    if len(result)>512:raise ValueError('Too many endpoint records')
    return {'format':1,'probe_url':probe_url,'endpoints':result}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--verified',required=True,type=Path,help='private local JSON array; no node data is printed')
    p.add_argument('--probe-url',required=True)
    p.add_argument('--out',required=True,type=Path)
    args=p.parse_args()
    result=build(json.loads(args.verified.read_text()),args.probe_url)
    with tempfile.NamedTemporaryFile(dir=args.out.parent,mode='w',delete=False) as f:
        name=Path(f.name)
        try:
            os.fchmod(f.fileno(),0o600)
            json.dump(result,f,separators=(',',':'));f.flush();os.fsync(f.fileno())
            os.replace(name,args.out)
        finally:name.unlink(missing_ok=True)
    print('Wrote',len(result['endpoints']),'endpoint fingerprints.')


if __name__=='__main__':main()

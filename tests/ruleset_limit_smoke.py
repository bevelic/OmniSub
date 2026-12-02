#!/usr/bin/env python3
"""Run a supplied native candidate in an isolated cwd, only synthetic local data."""
import argparse
import base64
import http.client
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time
from urllib.parse import urlencode


def request(port,query):
    connection=http.client.HTTPConnection('127.0.0.1',port,timeout=10)
    connection.request('GET','/sub?'+urlencode(query));response=connection.getresponse()
    data=response.read();connection.close();return response.status,data


def run(binary,configured,override,expected):
    with tempfile.TemporaryDirectory(prefix='omnisub-cap-smoke-') as tmp:
        root=Path(tmp);(root/'base').mkdir()
        with socket.socket() as probe:probe.bind(('127.0.0.1',0));port=probe.getsockname()[1]
        preference='[common]\nbase_path=base\ndefault_external_config=base/default.ini\nclash_rule_base=base/clash.yaml\nproxy_config=NONE\nproxy_ruleset=NONE\nproxy_subscription=NONE\n[server]\nlisten=127.0.0.1\nport='+str(port)+'\n[advanced]\nlog_level=info\n'
        if configured is not None:preference+='max_allowed_rulesets='+str(configured)+'\n'
        (root/'pref.ini').write_text(preference)
        (root/'base'/'clash.yaml').write_text('proxies: []\nproxy-groups: []\nrules: []\n')
        for count in (1,64,65,128,129):
            body='[custom]\nenable_rule_generator=true\noverwrite_original_rules=true\ncustom_proxy_group=Proxy`select`.*`[]DIRECT\n'
            body+=''.join('ruleset=Proxy,[]DOMAIN-SUFFIX,synthetic'+str(i)+'.invalid\n' for i in range(count))
            (root/'base'/('rules-'+str(count)+'.ini')).write_text(body)
        (root/'base'/'default.ini').write_text((root/'base'/'rules-1.ini').read_text())
        env={key:value for key,value in os.environ.items() if not key.startswith(('OMNISUB_','SUBCONVERTER_')) and key not in ('PORT','MANAGED_PREFIX','MANAGED_CONFIG_PREFIX')}
        if override is not None:env['OMNISUB_MAX_ALLOWED_RULESETS']=override
        with (root/'engine.log').open('w') as logs:
            process=subprocess.Popen([binary,'-f',str(root/'pref.ini')],cwd=root,env=env,stdout=logs,stderr=logs)
            try:
                for _ in range(100):
                    if process.poll() is not None:raise AssertionError('candidate exited: '+(root/'engine.log').read_text()[-2000:])
                    try:
                        connection=http.client.HTTPConnection('127.0.0.1',port,timeout=.2);connection.request('GET','/healthz');response=connection.getresponse();response.read();connection.close()
                        if response.status==200:break
                    except OSError:pass
                    time.sleep(.05)
                else:raise AssertionError('candidate did not start')
                source='ss://'+base64.urlsafe_b64encode(b'aes-128-gcm:synthetic-only').decode().rstrip('=')+'@127.0.0.1:443#synthetic'
                results={}
                for count in (64,65,128,129):
                    status,data=request(port,dict(target='clash',url=source,config='base/rules-'+str(count)+'.ini'))
                    wanted=200 if not expected or count<=expected else 400
                    assert status==wanted,(configured,override,count,status,data[:250])
                    if status==200:assert b'synthetic' in data
                    results[str(count)]=status
                print(json.dumps(dict(configured=configured,env=override,effective=expected,statuses=results)),flush=True)
            finally:
                process.terminate()
                try:process.wait(timeout=3)
                except subprocess.TimeoutExpired:process.kill();process.wait()


def main():
    parser=argparse.ArgumentParser();parser.add_argument('--binary',required=True);args=parser.parse_args()
    binary=str(Path(args.binary).resolve())
    for configured,override,expected in ((None,None,64),(128,None,128),(0,None,0),(256,'64',64),(64,'128',128),(0,'0',64),(128,'',64),(128,'junk',64),(128,'4097',64)):
        run(binary,configured,override,expected)

if __name__=='__main__':main()

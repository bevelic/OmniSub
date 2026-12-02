"""Offline tests: synthetic data only; engine integration belongs to isolated smoke suite."""
import base64
from collections import Counter
import importlib.util
import json
import os
from pathlib import Path
import socket
import tempfile
import unittest
from unittest.mock import patch
from urllib.parse import quote
import yaml
from cryptography.fernet import Fernet
from rename_rules import rename_names, RenameError
from smart_names import allocate
from source_preview import rewrite, unpack, exported_names, Snapshots
import hosted_gateway as gateway

RULE={'mode':'smart','version':'smart-v1'}
def records(names):return [{'name':n,'identity':{'server':str(i)+'.example.com','password':'synthetic'}} for i,n in enumerate(names)]

class SmartTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.env=patch.dict(os.environ,{'OMNISUB_NAME_KEY_FILE':self.tmp.name+'/name-key','OMNISUB_SNAPSHOT_DIR':self.tmp.name+'/cache','OMNISUB_LINK_KEY_FILE':self.tmp.name+'/link-key'})
        self.env.start();Path(self.tmp.name+'/link-key').write_bytes(Fernet.generate_key())
        self.network=patch.object(socket,'create_connection',side_effect=AssertionError('network forbidden'));self.network.start()
    def tearDown(self):self.network.stop();self.env.stop();self.tmp.cleanup()
    def test_acceptance_and_legacy(self):
        names=['Vendor US Seattle 1','[DE-03] tail','Vendor KR Seoul 1','Vendor HK city 2']
        self.assertEqual([r['after'] for r in allocate(records(names),RULE,b'key')],['美国 01','德国 03','韩国 01','香港 02'])
        self.assertEqual(rename_names({'mode':'region'},['[US-7]'])[0]['after'],'🇺🇸 美国 7')
    def test_numbers_order_collision(self):
        source=records(['US','US 1','US 01','US 007','US 105','US Hy2 TLS1.3 x3','美国 01'])
        a=allocate(source,RULE,b'key');b=allocate(list(reversed(source)),RULE,b'key')
        self.assertEqual([r['after'] for r in a],list(reversed([r['after'] for r in b])))
        self.assertEqual(len({r['after'] for r in a}),len(a))
        self.assertIn('美国 007',[r['after'] for r in a]);self.assertIn('美国 105',[r['after'] for r in a])
        rerun=[{**r,'name':row['after']} for r,row in zip(source,a)]
        self.assertEqual([r['after'] for r in allocate(rerun,RULE,b'key')],[r['after'] for r in a])
    def test_unknown_conflicts_tags(self):
        names=['business 4','US HK 1','NO support 2','US 1 x0.70 OpenAI AI 不支持Netflix','US 2 x1 x3']
        rule={**RULE,'keep_multiplier':True,'keep_words':['OpenAI','AI','Netflix']}
        rows=allocate(records(names),rule,b'key')
        self.assertEqual([r['after'] for r in rows[:3]],names[:3])
        self.assertEqual(rows[3]['after'],'美国 01 x0.7 OpenAI AI')
        self.assertEqual(rows[4]['after'],'美国 02');self.assertTrue(rows[4]['warnings'])
    def test_protocol_roundtrip(self):
        vm={'ps':'US 1','add':'vm.example.com','port':'443','id':'11111111-1111-4111-8111-111111111111'}
        ssr='ss.example.com:443:origin:aes-128-cfb:plain:c3ludGhldGlj/?remarks='+base64.urlsafe_b64encode(b'US 2').decode()+'&protoparam=c29tZQ'
        src=['trojan://synthetic@tr.example.com:443#US%203','vmess://'+base64.b64encode(json.dumps(vm).encode()).decode(),'ssr://'+base64.urlsafe_b64encode(ssr.encode()).decode()]
        parts,n,auth=gateway.inspect_sources('\n'.join(src))
        before,_=unpack(parts);changed,rows=rewrite(parts,RULE,b'key','clash');after,_=unpack(changed)
        self.assertEqual(n,3);self.assertEqual([r['identity'] for r in before],[r['identity'] for r in after])
        self.assertEqual([r['name'] for r in after],['美国 03','美国 01','美国 02'])
    def test_snapshot_shared_workers_and_owner(self):
        a=Snapshots();b=Snapshots();d={'sources':'synthetic'}
        token,_=a.put('owner',d,['private synthetic source']);self.assertEqual(b.get(token,'owner',d),['private synthetic source'])
        with self.assertRaises(RenameError):b.get(token,'other',d)
        with self.assertRaises(RenameError):b.get(token,'owner',{'sources':'changed'})
    def test_full_preview_and_first_download(self):
        calls=[]
        def engine(params):
            calls.append(params)
            data=params['url'].split('|');nodes=[]
            for part in data:
                if part.startswith('data:'):nodes.extend(yaml.safe_load(base64.b64decode(part.partition(',')[2]))['proxies'])
                else:
                    rs,_=unpack([part]);nodes.append({'name':rs[0]['name'],'type':'trojan','server':'tr.example.com','port':443,'password':'synthetic'})
            return yaml.safe_dump({'proxies':nodes,'proxy-groups':[{'name':'Proxy','type':'select','proxies':[n['name'] for n in nodes]}]}).encode()
        d={'sources':'trojan://synthetic@tr.example.com:443#US%201','target':'clash','list':True,'options':{'rename_rule':RULE}}
        with patch.object(gateway,'request_engine',engine),gateway.app.test_client() as c:
            preview=c.post('/api/links',json={**d,'action':'preview_sources'},base_url='https://example.com')
            self.assertEqual(preview.status_code,200,preview.json)
            self.assertEqual(preview.json['rows'][0]['after'],'美国 01')
            converted=c.post('/api/links',json={**d,'snapshot':preview.json['snapshot']},base_url='https://example.com')
            self.assertEqual(converted.status_code,200,converted.json)
            count=len(calls)
            downloaded=c.get(converted.json['path'],base_url='https://example.com')
            self.assertEqual(downloaded.status_code,200);self.assertEqual(len(calls),count)
            self.assertEqual(exported_names('clash',downloaded.data,{}),['美国 01'])
    def test_output_refs_and_boundaries(self):
        with self.assertRaises(RenameError):exported_names('clash',yaml.safe_dump({'proxies':[{'name':'a'}],'proxy-groups':[{'name':'group','proxies':['missing']}]}),{})
        rows=allocate(records(['US']*512),RULE,b'key');self.assertEqual(len({r['after'] for r in rows}),512)
        with self.assertRaises(RenameError):allocate(records(['US']*513),RULE,b'key')

if __name__=='__main__':unittest.main()

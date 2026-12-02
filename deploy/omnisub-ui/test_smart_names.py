"""Offline synthetic tests; real engine integration remains an isolated smoke gate.

2026-12-02 local Python 3.14 / PyYAML 6.0.4, one measured run per batch;
input: one YAML source with 20/200/512 synthetic Trojan records.
Rows: nodes | old rewrite seconds | new rewrite seconds | unpack seconds | peak bytes
20  | 0.042993 | 0.016682 | 0.002656 | 139704
200 | 2.754019 | 0.061339 | 0.025348 | 1416119
512 | 18.273765 | 0.149735 | 0.064954 | 3874791
After expanding aliases and precompiling the country patterns, the same local
20/200/512 fixture measured 0.006677/0.059420/0.151833 seconds.
Time excludes fixture creation; peak uses a separate tracemalloc run. The old
rewrite serialized each whole YAML document once per node; the new path once per
changed document. These are source-processing timings, not real-export timings.
"""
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
from source_preview import rewrite, unpack, exported_names, Snapshots, name_key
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
    def test_explicit_overlay_matches_exact_payloads_without_substrings(self):
        rows=[{"after":s} for s in ["美国 01", "美国 010", "🇨🇦 中转", "[SS] 原名"]]
        gateway.match_display(rows, ["[SS] 🇺🇸 美国 010","[VMess] 🇺🇸 美国 01","[Trojan] 中转","[SS] [SS] 原名"], {"append_type":True,"emoji":True})
        self.assertEqual([r["after"] for r in rows],["[VMess] 🇺🇸 美国 01","[SS] 🇺🇸 美国 010","[Trojan] 中转","[SS] [SS] 原名"])
        with self.assertRaises(gateway.InputError):
            gateway.match_display([{"after":"🇺🇸 中转"},{"after":"🇬🇧 中转"}],["[SS] 中转","[Trojan] 中转"],{"append_type":True,"emoji":True})

    def test_acceptance_and_legacy(self):
        names=['Vendor US Seattle 1','[DE-03] tail','Vendor KR Seoul 1','Vendor HK city 2']
        self.assertEqual([r['after'] for r in allocate(records(names),RULE,b'key')],['美国 01','德国 03','韩国 01','香港 02'])
        self.assertEqual(rename_names({'mode':'region'},['[US-7]'])[0]['after'],'🇺🇸 美国 7')
    def test_flags_aliases_conflicts_and_literal_words(self):
        names=['🇺🇸 synthetic premium 8','🇺🇸 synthetic premium 1','🇺🇸 DE route 2','🇺🇸 🇰🇷 route 3',
               '🇺🇸 United States Seattle7','Tokyo7','法蘭克福8','Switzerland 7','Mumbai8',
               'is it my preferred route','unknown premium 8']
        rows=allocate(records(names),RULE,b'key')
        self.assertEqual([r['after'] for r in rows[:2]],['美国 08','美国 01'])
        for i in [2,3,9,10]:self.assertEqual(rows[i]['after'],names[i])
        self.assertEqual(rows[2]['warnings'],['多个地区'])
        self.assertEqual([r['after'] for r in rows[4:9]],['美国 07','日本 07','德国 08','瑞士 07','印度 08'])
        self.assertFalse(any('🇺🇸' in r['after'] for r in rows if r['changed']))
        tags={**RULE,'keep_words':['AI','OpenAI','Disney','Disney+','A.I','literal[word]']}
        tagrows=allocate(records(['US 1 OpenAI Disney A.I literal[word]',
                                 'US 2 AI Disney+ A0I literalword',
                                 'US 3 不支持 Disney OpenAI',
                                 'US 4 A.Ix literal[other]']),tags,b'key')
        self.assertEqual(tagrows[0]['after'],'美国 01 OpenAI Disney+ A.I literal[word]')
        self.assertEqual(tagrows[1]['after'],'美国 02 AI Disney+')
        self.assertNotIn('Disney+',tagrows[2]['after'])
        self.assertEqual(tagrows[3]['after'],'美国 04')
        numeric=allocate(records(['US 2 literal[1]']),{**RULE,'keep_words':['literal[1]']},b'key')[0]
        self.assertEqual(numeric['after'],'美国 02 literal[1]')
        self.assertEqual(numeric['number_source'],'original')
    def test_existing_name_key_has_no_write_or_fsync(self):
        first=name_key()
        with patch('source_preview.os.fsync',side_effect=AssertionError('fsync existing key')), patch('source_preview.os.link',side_effect=AssertionError('link existing key')), patch('source_preview.secrets.token_hex',side_effect=AssertionError('temp name existing key')):
            self.assertEqual(name_key(),first)
        path=Path(os.environ['OMNISUB_NAME_KEY_FILE']);path.chmod(0o644)
        with self.assertRaises(RenameError):name_key()
        path.chmod(0o600);path.write_bytes(b'wrong')
        with self.assertRaises(RenameError):name_key()
        self.assertEqual(path.read_bytes(),b'wrong')

    def test_city_numbers_touching_letters_in_two_batches(self):
        batches=[['Vendor US-Seattle1','Vendor US-Seattle8','Vendor KR-Seoul1','Vendor KR-Seoul8','HK-Hy2-2'],
                 ['Vendor US-Seattle8 | IPLC','Vendor US-Seattle1 | IPLC','Vendor KR-Seoul8 | IPLC','Vendor KR-Seoul1 | IPLC','HK-Hy2-2']]
        expected=[['美国 01','美国 08','韩国 01','韩国 08','香港 02'],
                  ['美国 08','美国 01','韩国 08','韩国 01','香港 02']]
        for names,wanted in zip(batches,expected):
            source=records(names)
            a=allocate(source,RULE,b'key')
            b=allocate(list(reversed(source)),RULE,b'key')
            self.assertEqual([r['after'] for r in a],wanted)
            self.assertEqual([r['after'] for r in b],list(reversed(wanted)))
            self.assertTrue(all(r['number_source']=='original' for r in a))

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

class FormatAndPerformanceTests(unittest.TestCase):
    def yaml_part(self,n,names=None):
        return 'data:text/plain;base64,'+base64.b64encode(yaml.safe_dump({'proxies':[
            {'name': names[i] if names else 'US Seattle '+str(i+1), 'type':'trojan',
             'server':f'synthetic-{i}.example.com','port':443,'password':'synthetic'} for i in range(n)]}).encode()).decode()
    def test_yaml_one_dump_and_identity(self):
        source=self.yaml_part(512)
        before,_=unpack([source])
        with patch('source_preview.yaml.safe_dump',wraps=yaml.safe_dump) as dump:
            changed,rows=rewrite([source],RULE,b'key','clash')
            self.assertEqual(dump.call_count,1)
        after,_=unpack(changed)
        self.assertEqual([r['identity'] for r in before],[r['identity'] for r in after])
        again,rerows=rewrite(changed,RULE,b'key','clash')
        self.assertEqual(again,changed);self.assertFalse(any(r['changed'] for r in rerows))
    def test_unchanged_yaml_is_byte_preserved(self):
        source=self.yaml_part(2,['custom one','custom two'])
        with patch('source_preview.yaml.safe_dump',side_effect=AssertionError('unchanged document serialized')):
            self.assertEqual(rewrite([source],RULE,b'key','clash')[0],[source])
    def test_v2ray_profile_names_and_writeback(self):
        for scheme in ['v2rayn','v2rayng']:
            doc={'Remarks':'US 7','Address':'profile.example.com','Port':443,'Password':'synthetic','ProtoExtraObj':{'Flow':'synthetic'}}
            uri=scheme+'://trojan/'+base64.urlsafe_b64encode(json.dumps(doc).encode()).decode().rstrip('=')
            out,rows=rewrite([uri],RULE,b'key',scheme)
            updated=json.loads(base64.urlsafe_b64decode(out[0].split('/',3)[3]+'='*(-len(out[0].split('/',3)[3])%4)))
            self.assertEqual(updated,{**doc,'Remarks':'美国 07'})
            wrapped=base64.b64encode((out[0]+'\n').encode())
            self.assertEqual(exported_names(scheme,wrapped,{}),['美国 07'])
    def test_unwritable_vmess_and_allocation_idempotence(self):
        for doc in [{'add':'vm.example.com','port':443},{'ps':42,'add':'vm.example.com','port':443}]:
            uri='vmess://'+base64.b64encode(json.dumps(doc).encode()).decode()
            out,rows=rewrite([uri],RULE,b'key','clash')
            self.assertEqual(out,[uri]);self.assertFalse(rows[0]['changed'])
            self.assertIn('来源没有可写名称，保留原样',rows[0]['warnings'])
        rule={**RULE,'keep_multiplier':True,'keep_words':['OpenAI','AI','Disney+']}
        source=records(['US 007 x0.70 OpenAI AI Disney+','US TLS1.3 port 443 x3','US 01 x1.234567890123456789012345678901'])
        first=allocate(source,rule,b'key')
        second=allocate([{**r,'name':row['after']} for r,row in zip(source,first)],rule,b'key')
        self.assertEqual([r['after'] for r in first],[r['after'] for r in second])
        self.assertEqual(first[1]['number_source'],'automatic')
        self.assertIn('x1.234567890123456789012345678901',first[2]['after'])

    def test_synthetic_output_matrix(self):
        name='美国 01'
        doc={'ps':name,'add':'vm.example.com','port':'443','id':'11111111-1111-4111-8111-111111111111'}
        vmess='vmess://'+base64.b64encode(json.dumps(doc).encode()).decode()
        ssr='ssr://'+base64.urlsafe_b64encode(('ss.example.com:443:origin:aes-128-cfb:plain:c3ludGhldGlj/?remarks='+base64.urlsafe_b64encode(name.encode()).decode()).encode()).decode()
        fragment='trojan://synthetic@tr.example.com:443#'+quote(name)
        for target,lines in [('v2ray',[vmess]),('ssr',[ssr]),('shadowrocket',[vmess,ssr,fragment]),('mixed',[vmess,ssr,fragment])]:
            wrapped=base64.b64encode(('\n'.join(lines)+'\n').encode())
            self.assertEqual(exported_names(target,wrapped,{}),[name]*len(lines))
        for target in ['surge','surfboard','loon','quan']:
            section='SERVER' if target=='quan' else 'Proxy'
            ini=f'[{section}]\n{name} = trojan, tr.example.com, 443, password=synthetic\nDIRECT = direct\n'
            self.assertEqual(exported_names(target,ini,{target:section}),[name])
        self.assertEqual(exported_names('quanx',f'[server_local]\ntrojan=tr.example.com:443, password=synthetic, tag={name}\n',{'quanx':'server_local'}),[name])
        self.assertEqual(exported_names('mellow',f'[Endpoint]\n{name}, vmess1, vm.example.com:443\nDIRECT, builtin, freedom\n',{'mellow':'Endpoint'}),[name])
        for target in ['clash','clashr','stash']:
            self.assertEqual(exported_names(target,yaml.safe_dump({'proxies':[{'name':name}]}),{}),[name])
        self.assertEqual(exported_names('singbox',json.dumps({'outbounds':[{'tag':name,'server':'tr.example.com','type':'trojan'},{'tag':'Proxy','type':'selector','outbounds':[name],'default':name}]}),{}),[name])
        self.assertEqual(exported_names('sssub',json.dumps([{'server':'ss.example.com','remarks':name}]),{}),[name])
        ssd='ssd://'+base64.b64encode(json.dumps({'servers':[{'server':'ss.example.com','remarks':name}]}).encode()).decode()
        self.assertEqual(exported_names('ssd',ssd,{}),[name])
    def test_invalid_references_and_group_collisions(self):
        for text in ['[Proxy]\nnode = trojan, tr.example.com, 443\n[Proxy Group]\ngroup = select, missing\n',
                     '[Proxy]\nnode = trojan, tr.example.com, 443\n[Proxy Group]\nnode = select, DIRECT\n']:
            with self.assertRaises(RenameError):exported_names('surge',text,{'surge':'Proxy'})
        with self.assertRaises(RenameError):exported_names('singbox',json.dumps({'outbounds':[{'tag':'Proxy','type':'selector','outbounds':['missing']}]}),{})
        with self.assertRaises(RenameError):exported_names('clash',yaml.safe_dump({'proxies':[],'proxy-groups':[{'name':'g'},{'name':'g'}]}),{})

if __name__=='__main__':unittest.main()

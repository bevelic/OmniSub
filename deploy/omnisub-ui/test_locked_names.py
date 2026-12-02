"""Offline lock protection through parsing, display overlays and API snapshots."""
import base64
import json
import os
import tempfile
import unittest
from unittest.mock import patch
from urllib.parse import quote
from pathlib import Path
import yaml
from cryptography.fernet import Fernet
import hosted_gateway as gw
from rename_rules import rename_names, RenameError
from smart_names import allocate
from source_preview import unpack, exported_names

LOCK = 'SourceA 🔒 Tokyo01 (原名)'

def source(names):
    return yaml.safe_dump({'proxies':[dict(name=n,type='trojan',server=f'n{i}.example.org',port=443,password='synthetic') for i,n in enumerate(names)]},allow_unicode=True)

def engine(params):
    records,_=unpack(params['url'].split('|'))
    names=[r['name'] for r in records]
    if params.get('sort') == 'true': names.sort(reverse=True)
    if params.get('append_type') == 'true': names=['[Trojan] '+n for n in names]
    if params.get('add_emoji') == 'true': names=[n if n.startswith('[Trojan]') else '🇯🇵 '+n for n in names]
    return source(names).encode()

class LockedNamesTest(unittest.TestCase):
    def setUp(self):
        self.tmp=self.enterContext(tempfile.TemporaryDirectory())
        self.enterContext(patch.dict(os.environ, OMNISUB_RULES_DB=self.tmp+'/rules.db',OMNISUB_NAME_KEY_FILE=self.tmp+'/name-key',OMNISUB_LINK_KEY_FILE=self.tmp+'/link-key',OMNISUB_SNAPSHOT_DIR=self.tmp+'/cache',PUBLIC_HOST='synthetic.test'))
        Path(self.tmp+'/link-key').write_bytes(Fernet.generate_key())
    def test_every_rename_mode_and_any_lock_position(self):
        names=['🔒 US 1','US 🔒 2','US 3 🔒','US 4 (🔒)']
        for rule in [dict(mode='region'),dict(mode='literal',find='US',replace='JP'),dict(mode='regex',find='.*',replace='changed')]:
            self.assertEqual([r['after'] for r in rename_names(rule,names)],names)
        for version in ['smart-v1','smart-v2']:
            rows=allocate([dict(name=n,identity=i) for i,n in enumerate(names)],dict(mode='smart',version=version),b'key')
            self.assertEqual([r['after'] for r in rows],names)
    def test_legacy_display_sort_filter_and_preview_rows(self):
        for opts in [dict(rename='Source@Changed'),dict(rename_rule=dict(mode='smart',version='smart-v2')),dict(rename_rule=dict(mode='literal',find='Source',replace='Changed'))]:
            opts.update(sort=True,append_type=True,add_emoji=True,include='SourceA')
            d=dict(target='clash',template='default',sources=source([LOCK,'SourceA Tokyo02','SourceB Tokyo03']),list=True,options=opts)
            with patch.object(gw,'request_engine',side_effect=engine):
                raw,count,rows=gw.build(d,preview=True)
            self.assertEqual(count,2)
            self.assertIn(LOCK,exported_names('clash',raw,gw.ini_sections))
            row=next(r for r in rows if r['before']==LOCK)
            self.assertEqual(row['after'],LOCK); self.assertFalse(row['changed'])
    def test_incompatible_locked_name_only_skips_that_node_for_ini(self):
        from collections import Counter
        original=gw.materialize({'sources':source(['protected🔒=entry',LOCK,'plain'])})
        skips=Counter()
        kept=gw._candidates({'target':'surge'},original,skips)
        self.assertEqual([r['name'] for r in unpack(kept)[0]],[LOCK,'plain'])
        self.assertEqual(sum(skips.values()),1)
        self.assertEqual(gw._candidates({'target':'stash'},original,Counter()),original)

    def test_conflict_and_unrepresentable_names_fail(self):
        with self.assertRaisesRegex(gw.InputError,'重复'):
            gw.protect_locked(gw.inspect_sources(source([LOCK,LOCK]))[0],'clash')
        with self.assertRaisesRegex(gw.InputError,'分隔符'):
            gw.protect_locked(gw.inspect_sources(source(['🔒 name=bad']))[0],'surge')
        with self.assertRaises(RenameError):
            rename_names(dict(mode='literal',find='other',replace=LOCK),[LOCK,'other'])
    def test_formats_restore_names_and_references(self):
        mapping={'OmniSubLocked0000':LOCK,'OmniSubLocked0010':'🔒 second'}
        token=next(iter(mapping))
        for target in ['clash','stash','singbox','ssd','sssub','surge','quanx','v2ray','trojan']:
            with self.subTest(target=target):
                if target in ('clash','stash'):
                    raw=yaml.safe_dump({'proxies':[{'name':'[Trojan] '+token}], 'proxy-groups':[{'name':'group','proxies':[token]}]}).encode()
                elif target=='singbox':raw=json.dumps({'outbounds':[{'tag':'[Trojan] '+token},{'tag':'group','outbounds':[token]}]}).encode()
                elif target in ('ssd','sssub'):
                    raw=json.dumps({'servers':[{'remarks':'[Trojan] '+token}]}).encode()
                    if target=='ssd':raw=b'ssd://'+base64.b64encode(raw)
                elif target in gw.ini_sections:
                    raw=(('[server_local]\ntrojan=host:443,password=x,tag='+token) if target=='quanx' else '[Proxy]\n[Trojan] '+token+' = trojan, host, 443\n[Proxy Group]\ngroup = select, '+token).encode()
                else:raw=base64.b64encode(('trojan://synthetic@n.example.org:443#'+quote('[Trojan] '+token)).encode())
                result=gw.restore_locked(target,raw,mapping)
                decoded=base64.b64decode(result).decode() if target in ('v2ray','trojan') else (base64.b64decode(result[6:]).decode() if target=='ssd' else result.decode())
                self.assertNotIn(token,decoded)
                if target not in ('v2ray','trojan'):self.assertIn(LOCK,decoded)
                else:self.assertEqual(unpack(base64.b64decode(result).decode().splitlines())[0][0]['name'],LOCK)
    def test_http_preview_snapshot_and_sample(self):
        client=gw.app.test_client()
        d=dict(target='clash',template='default',sources=source([LOCK,'SourceA Tokyo02']),list=True,options=dict(append_type=True,sort=True))
        with patch.object(gw,'request_engine',side_effect=engine):
            preview=client.post('/api/links',json={**d,'action':'preview_sources'},base_url='https://synthetic.test',headers={'Origin':'https://synthetic.test'})
            self.assertEqual(preview.status_code,200,preview.json)
            self.assertEqual(preview.json['rows'][0]['after'],LOCK)
            converted=client.post('/api/links',json={**d,'snapshot':preview.json['snapshot']},base_url='https://synthetic.test',headers={'Origin':'https://synthetic.test'})
            self.assertEqual(converted.status_code,200,converted.json)
            response=client.get(converted.json['path'],base_url='https://synthetic.test')
            self.assertIn(LOCK,exported_names('clash',response.data,gw.ini_sections))

    def test_template_aliases_restored_before_membership(self):
        import private_profile
        from test_private_profile import fixture
        profile=fixture()
        profile['config']['proxy-groups'][0].update(filter='^SourceA',proxies=['REJECT'])
        d=dict(target='clash',template='site-'+'a'*24,sources=source([LOCK,'SourceB Tokyo02']),list=False,options=dict(append_type=True))
        with patch.object(gw.center,'site_profile',return_value=profile),patch.object(gw,'request_engine',side_effect=engine),patch.object(gw.site_profiles,'render',side_effect=private_profile.render):
            raw,count,rows=gw.build(d,preview=True)
        doc=yaml.safe_load(raw)
        self.assertEqual(doc['proxy-groups'][0]['proxies'],[LOCK])
        self.assertEqual(rows[0]['after'],LOCK)

    def test_partial_export_probe_keeps_protected_names(self):
        calls=[]
        def partial(params):
            calls.append(params)
            records,_=unpack(params['url'].split('|'))
            # The second source endpoint is consistently not exportable.
            names=[r['name'] for r in records if r['identity'].get('server') != 'n1.example.org']
            return source(names).encode()
        d=dict(target='clash',template='default',sources=source([LOCK,'SourceB Tokyo02']),list=True,options=dict(append_type=True,sort=True))
        with patch.object(gw,'request_engine',side_effect=partial):
            raw,count,rows=gw.build(d,preview=True)
        self.assertEqual(count,1)
        self.assertEqual(rows[0]['after'],LOCK)
        self.assertIn(LOCK,exported_names('clash',raw,gw.ini_sections))
        self.assertEqual(len(calls),3)

    def test_source_protocol_writers_preserve_full_lock_name(self):
        from source_preview import encode
        uri='trojan://synthetic@node.example.org:443#'+quote(LOCK)
        vm='vmess://'+base64.b64encode(json.dumps(dict(v='2',ps=LOCK,add='node.example.org',port='443',id='00000000-0000-0000-0000-000000000001')).encode()).decode()
        ssr='ssr://'+encode('node.example.org:443:origin:aes-128-gcm:plain:c3ludGhldGlj/?remarks='+encode(LOCK))
        v2='v2rayn://trojan/'+encode(json.dumps(dict(Remarks=LOCK,Address='node.example.org',Port=443,Password='synthetic')))
        yamlpart='data:text/plain;base64,'+base64.b64encode(source([LOCK]).encode()).decode()
        for item in [uri,vm,ssr,v2,yamlpart]:
            with self.subTest(kind=item.split(':',1)[0]):
                parts,mapping=gw.protect_locked([item],'trojan')
                token=next(iter(mapping))
                self.assertEqual(unpack(parts)[0][0]['name'],token)
                output=gw.restore_locked('trojan',base64.b64encode('\n'.join(parts).encode()),mapping) if not item.startswith('data:') else gw.restore_locked('clash',base64.b64decode(parts[0].partition(',')[2]),mapping)
                names=exported_names('clash' if item.startswith('data:') else 'trojan',output,gw.ini_sections)
                self.assertEqual(names,[LOCK])

    def test_unknown_engine_mutation_fails_closed(self):
        with self.assertRaisesRegex(gw.InputError,'改写'):
            gw.restore_locked('clash',yaml.safe_dump({'proxies':[dict(name='OmniSubLocked0000 2')]}).encode(),{'OmniSubLocked0000':LOCK})

    def test_restored_sort_uses_real_labels_and_type_precedence(self):
        names=['Z 🔒','A 🔒','Middle','[Trojan] B 🔒']
        d=dict(target='clash',template='default',sources=source(names),list=True,options=dict(sort=True,append_type=True))
        with patch.object(gw,'request_engine',side_effect=engine):
            raw,_=gw.build(d)
        self.assertEqual(exported_names('clash',raw,gw.ini_sections),['A 🔒','[Trojan] Middle','Z 🔒','[Trojan] B 🔒'])
        for target,raw in [
            ('singbox',json.dumps({'outbounds':[dict(tag=n,server='n.example.org') for n in names]+[dict(tag='group',outbounds=['DIRECT']+names)]}).encode()),
            ('surge',('[Proxy]\n'+'\n'.join(n+' = trojan, node, 443' for n in names)+'\n[Proxy Group]\ngroup = select, DIRECT, '+', '.join(names)+'\n').encode()),
            ('trojan',base64.b64encode('\n'.join('trojan://x@node:443#'+quote(n) for n in names).encode()))]:
            result=gw.sort_restored(target,raw,names,set(n for n in names if '🔒' in n),{})
            if target=='singbox': actual=[n['tag'] for n in json.loads(result)['outbounds'] if n.get('server')]
            elif target=='surge':actual=[line.partition(' = ')[0] for line in result.decode().splitlines() if ' = trojan' in line]
            else:actual=exported_names(target,result,gw.ini_sections)
            self.assertEqual(actual,sorted(names))
            if target=='singbox':self.assertEqual(json.loads(result)['outbounds'][-1]['outbounds'],['DIRECT']+sorted(names))
            if target=='surge':self.assertIn('group = select, DIRECT, '+', '.join(sorted(names)),result.decode())

    def test_completely_lost_protection_and_flag_change_rejected(self):
        for opts in [{},{'append_type':True}]:
            d=dict(target='clash',template='default',sources=source([LOCK]),list=True,options=opts)
            with patch.object(gw,'request_engine',return_value=source(['unrelated']).encode()),self.assertRaises(gw.InputError):
                gw.build(d)
        # Exact preservation is stricter than the display matcher's flag stripping.
        d=dict(target='clash',template='default',sources=source(['🇯🇵 '+LOCK]),list=True,options={'remove_emoji':True})
        with patch.object(gw,'request_engine',return_value=source([LOCK]).encode()),self.assertRaisesRegex(gw.InputError,'受保护'):
            gw.build(d)

    def test_dialer_reference_follows_protected_and_ordinary_renames(self):
        original=yaml.safe_load(source([LOCK,'SourceB Tokyo02']))
        original['proxies'][0]['dialer-proxy']='SourceB Tokyo02'
        original['proxies'][1]['dialer-proxy']=LOCK
        # Exercise each direction independently; a cycle is not a valid config.
        for index in [0,1]:
            doc=json.loads(json.dumps(original))
            del doc['proxies'][1-index]['dialer-proxy']
            d=dict(target='clash',template='default',sources=yaml.safe_dump(doc),list=True,options=dict(rename_rule=dict(mode='literal',find='SourceB',replace='Changed')))
            def keep_nodes(params):
                nodes=[]
                for part in params['url'].split('|'):
                    nodes.extend(yaml.safe_load(base64.b64decode(part.partition(',')[2]))['proxies'])
                ref=nodes[index]['dialer-proxy']
                self.assertIn(ref,[n['name'] for n in nodes])
                return yaml.safe_dump({'proxies':nodes}).encode()
            with patch.object(gw,'request_engine',side_effect=keep_nodes):raw,_=gw.build(d)
            nodes=yaml.safe_load(raw)['proxies']
            self.assertEqual(nodes[index]['dialer-proxy'],nodes[1-index]['name'])

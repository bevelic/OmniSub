"""Source-tag membership survives display renaming without exporting source names."""
import base64
import copy
import os
import tempfile
import unittest
from unittest.mock import patch
import yaml
import hosted_gateway as gateway
import rules_center as center
import private_profile
from test_private_profile import fixture,input_raw
from cryptography.fernet import Fernet


class PrivateAliasesTest(unittest.TestCase):
    def test_alias_materialization_both_clients(self):
        for target in ('clash','stash'):
            profile=fixture(target)
            profile['config']['proxy-groups'][0].update(filter='^SourceA',**{'exclude-filter':'blocked'})
            profile['config']['proxy-groups'][0]['proxies']=['REJECT']
            incoming=yaml.safe_load(input_raw())['proxies'][0]
            nodes=[dict(incoming,name='日本 01'),dict(incoming,name='日本 02')]
            aliases={'日本 01':'SourceA Tokyo01','日本 02':'SourceA blocked Tokyo02'}
            output=private_profile.render(profile,yaml.safe_dump({'proxies':nodes}),original_names=aliases)
            doc=yaml.safe_load(output)
            self.assertEqual(doc['proxy-groups'][0]['proxies'],['日本 01'])
            self.assertNotIn('proxy-providers',doc)
            self.assertNotIn('SourceA',output.decode())
            self.assertEqual(len(doc['proxies']),3)

    def test_missing_extra_or_invalid_alias_rejected(self):
        for mapping in ({},{'wrong':'old'},{'Region one':'old','extra':'old'},{'Region one':'x'*513}):
            with self.assertRaises(ValueError):private_profile.render(fixture(),input_raw(),original_names=mapping)

    def test_http_smart_and_advanced_membership(self):
        with tempfile.TemporaryDirectory() as root,patch.dict(os.environ,OMNISUB_RULES_DB=root+'/rules.db',OMNISUB_LINK_KEY_FILE=root+'/link-key',OMNISUB_NAME_KEY_FILE=root+'/name-key',OMNISUB_SITE_PROFILES='',OMNISUB_ADMIN_PIN='314159',PUBLIC_HOST='synthetic.test'):
            with open(root+'/link-key','wb') as stream:stream.write(Fernet.generate_key())
            profile=fixture()
            profile['config']['proxy-groups'][0].update(filter='^SourceA',proxies=['REJECT'],**{'exclude-filter':'blocked'})
            proto=yaml.safe_load(input_raw())['proxies'][0]
            source=yaml.safe_dump({'proxies':[dict(proto,name='SourceA Tokyo01'),dict(proto,name='SourceA blocked Tokyo02'),dict(proto,name='SourceB Tokyo03')]})
            def engine(params):
                parts=params['url'].split('|')
                nodes=[]
                for part in parts:
                    nodes.extend(yaml.safe_load(base64.b64decode(part.partition(',')[2]))['proxies'])
                if params.get('append_type') == 'true':
                    for node in nodes:node['name']='[SS] '+node['name']
                return yaml.safe_dump({'proxies':nodes}).encode()
            client=gateway.app.test_client()
            rules=[dict(rename_rule=dict(mode='smart',version='smart-v2')),dict(rename_rule=dict(mode='literal',find='SourceA ',replace='')),dict(append_type=True)]
            with patch.object(center,'site_profile',return_value=profile),patch.object(gateway.site_profiles,'render',side_effect=private_profile.render),patch.object(gateway,'request_engine',side_effect=engine):
                for opts in rules:
                    response=client.post('/api/links',json=dict(target='clash',sources=source,template='site-'+'a'*24,template_pin='314159',options=opts),base_url='https://synthetic.test',headers={'Origin':'https://synthetic.test'})
                    self.assertEqual(response.status_code,200,response.json)
                    response=client.get(response.json['path'],base_url='https://synthetic.test')
                    self.assertEqual(response.status_code,200,response.json)
                    doc=yaml.safe_load(response.data)
                    selected=doc['proxy-groups'][0]['proxies']
                    self.assertEqual(len(selected),1)
                    self.assertIn('01',selected[0])
                    self.assertNotIn('blocked',selected[0])
                    self.assertNotIn('filter',doc['proxy-groups'][0])
                    self.assertNotIn('proxy-providers',doc)

    def test_unverifiable_display_mapping_stops_before_template_render(self):
        profile=fixture()
        d=dict(target='clash',sources=input_raw().decode(),template='site-'+'a'*24,list=False,options={'append_type':True})
        with patch.object(center,'site_profile',return_value=profile),patch.object(gateway,'request_engine',return_value=input_raw('unrelated output')),patch.object(gateway.site_profiles,'render') as render:
            with self.assertRaises(gateway.InputError):gateway.build(d)
            render.assert_not_called()

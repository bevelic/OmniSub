"""Opt-in public routes use synthetic input labels only, without fixed nodes."""
import base64
import copy
import os
import tempfile
import unittest
from unittest.mock import patch
import yaml
import hosted_gateway as gateway
import rules_center as center
import site_profiles as profiles


def profile():
    return dict(format=1,title='Synthetic public routes',targets=['clash','stash'],config={
        'mode':'rule','proxy-groups':[dict(name='US route',type='fallback',**{'site-routes':'us-egress'},proxies=['REJECT'],url='https://example.com/check',interval=300,lazy=False)],
        'rules':['DOMAIN-SUFFIX,service.invalid,US route','GEOIP,CN,DIRECT','MATCH,US route']})


def raw(names):
    return yaml.safe_dump({'proxies':[dict(name=name,type='ss',server='synthetic.invalid',port=443,password='synthetic-only',udp=True) for name in names]}).encode()


class PublicRoutesTest(unittest.TestCase):
    def test_priority_and_only_strict_country_single_role(self):
        names=['US DIA 01','US CN2 02','JP CN2 03','HK US CN2 04','香港转美 CN2','US CN2 DIA 05','US Netflix 06','AUS CN2 07','US not CN2 08','US no-DIA 09','US CN2不可用','US CN2 via Tokyo','US MEDIATOR','US-CN20']
        for target in ('clash','stash'):
            p=profile();p['targets']=[target]
            result=yaml.safe_load(profiles.render(p,raw(names)))
            self.assertEqual(result['proxy-groups'][0]['proxies'],['US CN2 02','香港转美 CN2','US DIA 01','US Netflix 06','US MEDIATOR'])
            self.assertNotIn('site-routes',result['proxy-groups'][0])
            self.assertEqual(result['proxy-groups'][0]['type'],'fallback')
            self.assertEqual(len(result['proxies']),len(names))
            self.assertEqual(result['rules'],p['config']['rules'])

    def test_empty_candidates_fail_closed(self):
        result=yaml.safe_load(profiles.render(profile(),raw(['JP CN2','Unknown regular','US CN2 DIA'])))
        self.assertEqual(result['proxy-groups'][0]['proxies'],['REJECT'])
        self.assertEqual(len(result['proxies']),3)

    def test_aliases_conflicts_and_input_options(self):
        original={'美国 01':'US DIA 01','美国 02':'US CN2 02','美国 03':'HK US CN2 03','US route':'US CN2 04'}
        result=yaml.safe_load(profiles.render(profile(),raw(list(original)),original_names=original))
        self.assertEqual(result['proxy-groups'][0]['proxies'],['美国 02','US route','美国 01'])
        self.assertNotEqual(result['proxy-groups'][0]['name'],'US route')
        self.assertTrue(result['rules'][-1].endswith(','+result['proxy-groups'][0]['name']))
        self.assertTrue(all(node['udp'] for node in result['proxies']))
        with self.assertRaises(ValueError):profiles.render(profile(),raw(['美国 01']),original_names={})

    def test_opt_in_schema_is_narrow(self):
        self.assertIs(profiles.validate(profile())['config']['proxy-groups'][0]['lazy'],False)
        mutations=[lambda g:g.pop('site-routes'),lambda g:g.update(type='select'),lambda g:g.update(proxies=['DIRECT']),lambda g:g.update(use=['input']),lambda g:g.update(lazy=True),lambda g:g.update(**{'site-routes':'other'}),lambda g:g.update(filter='.*')]
        for mutate in mutations:
            p=profile();mutate(p['config']['proxy-groups'][0])
            with self.assertRaises(ValueError):profiles.validate(p)
        p=profile();p['config']['proxies']=[]
        with self.assertRaises(ValueError):profiles.validate(p)

    def test_unmarked_legacy_template_keeps_all_inputs(self):
        p=profile();p['config']['proxy-groups']=[dict(name='All',type='select',use=['input'])];p['config']['rules']=['MATCH,All']
        result=yaml.safe_load(profiles.render(p,raw(['JP CN2','US DIA'])))
        self.assertEqual(result['proxy-groups'][0]['proxies'],['JP CN2','US DIA'])

    def test_gateway_smart_preview_filter_and_refresh_inputs(self):
        with tempfile.TemporaryDirectory() as root,patch.dict(os.environ,OMNISUB_NAME_KEY_FILE=root+'/name-key'):
            p=profile()
            source=raw(['US DIA 01','US CN2 02','US CN2 03 excluded','HK US CN2 04']).decode()
            d=dict(target='clash',sources=source,template='site-'+'a'*24,list=False,options={'rename_rule':dict(mode='smart',version='smart-v2'),'exclude':'excluded'})
            def engine(params):
                nodes=[]
                for part in params['url'].split('|'):
                    nodes.extend(yaml.safe_load(base64.b64decode(part.partition(',')[2]))['proxies'])
                return yaml.safe_dump({'proxies':nodes}).encode()
            with patch.object(center,'site_profile',return_value=p),patch.object(gateway,'request_engine',side_effect=engine):
                output,count,rows=gateway.build(d,preview=True)
                refreshed,refresh_count=gateway.build(d)
            result=yaml.safe_load(output)
            self.assertEqual(count,3)
            self.assertEqual(refresh_count,3)
            self.assertEqual(len(rows),3)
            self.assertEqual(result['proxy-groups'][0]['proxies'],['美国 02','美国 01'])
            self.assertEqual(yaml.safe_load(refreshed)['proxy-groups'],result['proxy-groups'])
            self.assertNotIn('excluded',output.decode())
            self.assertNotIn('US DIA 01',output.decode())


    def test_final_three_tiers_and_strict_direction(self):
        names=['US DIA 09','LAX 08','美国 07','HK→US 06','HK->US 05','香港转美 04','香港转美国 03','US CN2 02','美国 CN2 01','US->HK 11','美国转日本 12','香港转日本 13','HK->US->JP 14','香港 US 15','US HK 16','未知机场 17','HK→US CN2 DIA 18','US CN2 via HK','JP DIA','DIA only']
        expected=['US CN2 02','美国 CN2 01','HK→US 06','HK->US 05','香港转美 04','香港转美国 03','US DIA 09','LAX 08','美国 07']
        for target in ('clash','stash'):
            p=profile();p['targets']=[target]
            output=yaml.safe_load(profiles.render(p,raw(names)))
            self.assertEqual(output['proxy-groups'][0]['proxies'],expected)

    def test_renamed_hk_to_us_keeps_original_direction(self):
        aliases={'美国 01':'US DIA 01','美国 02':'HK->US 02','美国 03':'US CN2 03','美国 04':'US->HK 04','美国 05':'Unknown'}
        result=yaml.safe_load(profiles.render(profile(),raw(list(aliases)),original_names=aliases))
        self.assertEqual(result['proxy-groups'][0]['proxies'],['美国 03','美国 02','美国 01'])

    def test_false_us_qualifiers_and_city_substrings_are_rejected(self):
        invalid=['US CN2 回国','美国 DIA 回国','非美国 CN2','伪美国 DIA','偽美國 CN2','not US CN2','fake LAX 01','non-USA DIA','pseudo-Seattle CN2','US 回香港','New Yorkish CN2','Los Angelestown DIA','business DIA','NOLAX CN2','HK->非美国 DIA','HK->US 回国']
        for label in invalid:
            with self.subTest(label=label):self.assertIsNone(profiles.us_route_role(label))
        result=yaml.safe_load(profiles.render(profile(),raw(invalid)))
        self.assertEqual(result['proxy-groups'][0]['proxies'],['REJECT'])

"""Synthetic rendering checks; no deployment configuration or network access."""
import copy
import unittest
import yaml
import private_profile as module


def fixture(target='clash'):
    return dict(format=2,title='Synthetic reviewed profile',targets=[target],locked=True,sort_order=0,config={
        'mode':'rule','proxies':[dict(name='fixed',type='ss',server='fixed.invalid',port=443,password='fixture-fixed')],
        'proxy-groups':[dict(name='Pick',type='select',proxies=['fixed','REJECT'],use=['input'],filter='^(?=.*Region).*'),
                        dict(name='No match',type='select',proxies=['REJECT'],use=['input'],filter='never-match')],
        'rule-providers':{'set':dict(type='http',behavior='classical',format='yaml',url='https://example.com/rules',path='./ruleset/set.yaml',interval=86400)},
        'rules':['IP-ASN,13335,Pick,no-resolve','RULE-SET,set,Pick,no-resolve','MATCH,Pick']})


def input_raw(name='Region one'):
    return yaml.safe_dump({'proxies':[dict(name=name,type='ss',server='input.invalid',port=443,password='fixture-secret',udp=True,tfo=False)]}).encode()


class PrivateProfileTest(unittest.TestCase):
    def test_anywhere_lock_family_preserves_full_constraints_and_names(self):
        labels = ['🔒 US CN2', 'US CN2 🔒', 'US 🔒 backup', 'HK CN2 🔒', 'US airport', 'HK airport']
        expected_members = [labels[:2], labels[:3], ['US airport'], ['US airport', 'HK airport'], ['US airport']]
        expressions = [r'^🔒\s+.*US.*CN2', r'^🔒\s+.*US', r'^(?!🔒).*US', r'^[^🔒].*airport', r'^US airport$']
        raw = yaml.safe_dump({'proxies': [dict(name=n, type='ss', server='input.invalid', port=443, password='opaque') for n in labels]})
        for target in ('stash', 'clash'):
            profile = fixture(target)
            profile['config']['proxy-groups'] = [dict(name='G'+str(i), type='select', use=['input'], filter=f, proxies=[]) for i, f in enumerate(expressions)]
            profile['config']['rules'] = ['MATCH,G0']
            result = yaml.safe_load(module.render(profile, raw))
            self.assertEqual([g['proxies'] for g in result['proxy-groups']], expected_members)
            self.assertEqual([n['name'] for n in result['proxies'][1:]], labels)
            self.assertNotIn('proxy-providers', result)
            self.assertEqual(result['proxies'][0], profile['config']['proxies'][0])

    def test_marker_filter_fragment_priority_exclusion_and_unrelated_regex(self):
        profile = fixture('stash')
        labels = ['US tail 🔒', 'HK middle 🔒 CN2', 'US airport']
        raw = yaml.safe_dump({'proxies': [dict(name=n, type='ss', server='input.invalid', port=443) for n in labels]})
        group = profile['config']['proxy-groups'][0]
        group.update(proxies=[], filter=r'^🔒\s+.*HK`^🔒\s+.*US')
        result = yaml.safe_load(module.render(profile, raw))
        self.assertEqual(result['proxy-groups'][0]['proxies'], ['HK middle 🔒 CN2', 'US tail 🔒'])
        group['exclude-filter'] = r'^🔒\s+.*CN2'
        result = yaml.safe_load(module.render(profile, raw))
        self.assertEqual(result['proxy-groups'][0]['proxies'], ['US tail 🔒'])
        group.update(filter=r'^US tail', **{'exclude-filter': 'never-match'})
        result = yaml.safe_load(module.render(profile, raw))
        self.assertEqual(result['proxy-groups'][0]['proxies'], ['US tail 🔒'])

    def test_clash_preserves_fixed_and_native_groups(self):
        profile=fixture(); before=copy.deepcopy(profile)
        self.assertIs(module.validate(profile),profile)
        result=yaml.safe_load(module.render(profile,input_raw()))
        self.assertEqual(profile,before)
        self.assertEqual(result['proxies'],profile['config']['proxies'])
        self.assertEqual(result['proxy-groups'],profile['config']['proxy-groups'])
        self.assertEqual(result['proxy-providers']['input']['payload'],yaml.safe_load(input_raw())['proxies'])
        self.assertEqual(result['rules'],profile['config']['rules'])

    def test_stash_filter_order_and_fallback(self):
        profile=fixture('stash')
        result=yaml.safe_load(module.render(profile,input_raw()))
        self.assertNotIn('proxy-providers',result)
        self.assertEqual(result['proxy-groups'][0]['proxies'],['fixed','Region one'])
        self.assertEqual(result['proxy-groups'][1]['proxies'],['REJECT'])
        self.assertNotIn('filter',result['proxy-groups'][0])
        self.assertNotIn('use',result['proxy-groups'][0])
        self.assertEqual(result['proxies'][1],yaml.safe_load(input_raw())['proxies'][0])

    def test_name_conflicts_rejected_without_credentials(self):
        for name in ('fixed','Pick','DIRECT','x'*129):
            with self.subTest(name=name),self.assertRaises(ValueError) as caught:
                module.render(fixture(),input_raw(name))
            self.assertNotIn('fixture-secret',str(caught.exception))
        duplicate=yaml.safe_load(input_raw());duplicate['proxies']*=2
        with self.assertRaises(ValueError): module.render(fixture(),yaml.safe_dump(duplicate))

    def test_policy_graph_and_rules(self):
        mutations=[
            lambda c:c['proxy-groups'][0].update(proxies=['Missing']),
            lambda c:c['proxy-groups'][0].update(proxies=['Pick']),
            lambda c:c['rules'].insert(0,'MATCH,Pick'),
            lambda c:c['rules'].append('DOMAIN,example.com,Pick'),
            lambda c:c['rules'].__setitem__(0,'RULE-SET,absent,Pick'),
            lambda c:c['rules'].__setitem__(0,'IP-ASN,0,Pick'),
            lambda c:c['rules'].__setitem__(0,'IP-CIDR,fixture-secret,Pick'),
            lambda c:c['proxy-groups'][0].update(filter='['),
            lambda c:c['proxy-groups'][0].update(use=['upstream']),
            lambda c:c['proxy-groups'][0].update(name='fixed'),
        ]
        for mutate in mutations:
            profile=fixture();mutate(profile['config'])
            with self.assertRaises(ValueError) as caught: module.validate(profile)
            self.assertNotIn('fixture-secret',str(caught.exception))

    def test_rejects_unreviewed_management_and_upstream_settings(self):
        for key in ('secret','external-controller','script','proxy-providers','unknown'):
            profile=fixture();profile['config'][key]='fixture-secret'
            with self.assertRaises(ValueError):module.validate(profile)
        profile=fixture();profile['config']['dns']={'secret':'fixture-secret'}
        with self.assertRaises(ValueError):module.validate(profile)
        profile=fixture();profile['config']['rule-providers']['set']['type']='file'
        with self.assertRaises(ValueError):module.validate(profile)

    def test_rejects_input_provider_and_malformed_yaml(self):
        for raw in (b'[broken',b'proxy-providers: {remote: {type: http}}',b'null',b'proxies: []'):
            with self.assertRaises(ValueError):module.render(fixture(),raw)

    def test_preserves_reviewed_optional_settings(self):
        profile=fixture();profile['config'].update(dns={'enable':True,'nameserver':['https://example.com/dns-query']},tun={'enable':False},profile={'store-selected':True})
        result=yaml.safe_load(module.render(profile,input_raw()))
        self.assertEqual(result['dns'],profile['config']['dns'])
        self.assertEqual(result['profile'],{'store-selected':True})

    def test_backtick_filters_follow_fragment_order_and_deduplicate(self):
        # Matches the ordered OR + first-name-wins behavior of Mihomo GroupBase.
        for target in ('clash','stash'):
            profile=fixture(target)
            group=profile['config']['proxy-groups'][0]
            group.update(filter='(?i)^a`(?i)b')
            aliases={'display-1':'B-only','display-2':'A-first','display-3':'a-b'}
            prototype=yaml.safe_load(input_raw())['proxies'][0]
            raw=yaml.safe_dump({'proxies':[dict(prototype,name=name) for name in aliases]})
            result=yaml.safe_load(module.render(profile,raw,original_names=aliases))
            # Explicit fixed candidate is unmatched, so the multi-provider global
            # reorder puts it after the candidates matched by the filter fragments.
            self.assertEqual(result['proxy-groups'][0]['proxies'],['display-2','display-3','display-1','fixed'])
            group['exclude-filter']='(?i)b-only`(?i)^fixed$'
            result=yaml.safe_load(module.render(profile,raw,original_names=aliases))
            self.assertEqual(result['proxy-groups'][0]['proxies'],['display-2','display-3'])
            self.assertNotIn('filter',result['proxy-groups'][0])
            self.assertNotIn('exclude-filter',result['proxy-groups'][0])

    def test_native_inline_keeps_backtick_filter_fields(self):
        profile=fixture()
        group=profile['config']['proxy-groups'][0]
        group.update(filter='(?i)^region`(?i)backup',**{'exclude-filter':'(?i)disabled`(?i)blocked'})
        output=yaml.safe_load(module.render(profile,input_raw()))
        self.assertEqual(output['proxy-groups'],profile['config']['proxy-groups'])
        self.assertEqual(output['proxy-providers']['input']['type'],'inline')

    def test_filter_fragment_errors_are_generic_and_bounded(self):
        for expression in ('(?i)a`[','`'.join(['a']*17)):
            profile=fixture();profile['config']['proxy-groups'][0]['filter']=expression
            with self.assertRaises(ValueError) as caught:module.validate(profile)
            self.assertNotIn(expression,str(caught.exception))

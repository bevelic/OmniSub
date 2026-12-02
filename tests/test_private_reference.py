import copy
import importlib.util
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location('acceptance', Path(__file__).resolve().parents[1] / 'tools/verify_private_reference.py')
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


def fixture():
    return {'proxies': [{'name': 'fixed', 'password': 'opaque\nsecret', 'server': 'example.invalid'}],
            'proxy-groups': [{'name': 'pick', 'type': 'select', 'proxies': ['fixed']}],
            'rules': ['DOMAIN,google.com,pick', 'MATCH,pick'], 'proxy-providers': {}, 'rule-providers': {},
            'dns': {'listen': ':53', 'nameserver': ['https://dns.google/dns-query#old']},
            'external-controller': '127.0.0.1:9090', 'allow-lan': True}


class Acceptance(unittest.TestCase):
    def test_exact_and_secret_mutation(self):
        e = fixture(); a = copy.deepcopy(e)
        self.assertTrue(m.compare(e, a)['passed'])
        a['proxies'][0]['password'] += ' '
        r = m.compare(e, a)
        self.assertIn('fixed_node_fields_changed', r['differences'])
        self.assertNotIn('opaque', str(r)); self.assertNotIn('fixed', str(r['counts']))

    def test_builtin_fallback(self):
        e = fixture(); e['proxy-groups'] *= 97
        a = fixture(); a['proxy-groups'] = []; a['rules'] = []
        self.assertIn('suspected_builtin_base_fallback', m.compare(e, a)['differences'])

    def test_deployed_google(self):
        e = fixture(); a = copy.deepcopy(e)
        a.pop('external-controller'); a['allow-lan'] = False; a['dns'].pop('listen')
        a['dns'] = m.site_egress._dns(a['dns'], m.site_egress.POLICY)
        a['rules'] = [*m.site_egress._PREFIX, 'MATCH,pick']
        a['proxy-groups'].append({'name': m.site_egress.POLICY, 'type': 'fallback', 'url': 'https://probe.invalid',
                                  'interval': 60, 'lazy': False, 'proxies': ['fixed']})
        a['proxies'][0]['benchmark-url'] = 'https://probe.invalid'
        self.assertTrue(m.compare(e, a, deployed=True, google=True)['passed'])
        a['rules'][-1] = 'MATCH,DIRECT'
        self.assertIn('rules_changed', m.compare(e, a, deployed=True, google=True)['differences'])

    def test_inline_input_expansion(self):
        e = fixture(); a = copy.deepcopy(e)
        e['proxy-providers'] = {'input': {'url': 'https://source.invalid'}}
        e['proxy-groups'][0].update(use=['input'], filter='HK')
        a['proxies'].append({'name': 'renamed', 'password': 'synthetic'})
        a['proxy-groups'][0]['proxies'].append('renamed')
        r = m.compare(e, a, inline_inputs=True, original_names={'renamed': 'HK original'})
        self.assertTrue(r['passed'])
        self.assertEqual(r['limitations'], [])
        self.assertTrue(m.compare(e, a, inline_inputs=True)['limitations'])
        a['proxy-groups'][0]['proxies'].remove('fixed')
        self.assertIn('explicit_group_members_changed', m.compare(e, a, inline_inputs=True)['differences'])

    def test_lock_family_acceptance_uses_original_names_and_full_regex(self):
        e = fixture(); a = copy.deepcopy(e)
        e['proxy-providers'] = {'input': {'url': 'https://source.invalid'}}
        e['proxy-groups'] = [dict(name='self', type='select', proxies=['fixed'], use=['input'], filter=r'^🔒\s+.*US.*CN2'),
                             dict(name='airport', type='select', proxies=[], use=['input'], filter=r'^(?!🔒).*US')]
        a['proxies'] += [dict(name='one'), dict(name='two'), dict(name='three')]
        a['proxy-groups'] = [dict(name='self', type='select', proxies=['fixed', 'one']),
                             dict(name='airport', type='select', proxies=['three'])]
        originals = {'one': 'US CN2 tail 🔒', 'two': 'HK CN2 tail 🔒', 'three': 'US airport'}
        self.assertTrue(m.compare(e, a, inline_inputs=True, original_names=originals)['passed'])
        a['proxy-groups'][0]['proxies'].append('two')
        self.assertIn('proxy_groups_changed', m.compare(e, a, inline_inputs=True, original_names=originals)['differences'])

    def test_provider_not_interchangeable(self):
        e = fixture(); a = copy.deepcopy(e)
        e['proxy-providers'] = {'input': {'url': 'https://source.invalid'}}
        r = m.compare(e, a)
        self.assertIn('proxy_providers_changed', r['differences'])
        self.assertEqual(r['delivery']['expected']['proxy_providers'], 1)


if __name__ == '__main__':
    unittest.main()

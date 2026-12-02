import copy
import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import yaml
import site_profiles as sp


def profile():
    return {'format': 1, 'title': '站点模板', 'targets': ['clash', 'stash'], 'config': {
        'mode': 'rule', 'allow-lan': False, 'mixed-port': 7890, 'log-level': 'info', 'ipv6': True,
        'proxy-groups': [
            {'name': 'Proxy', 'type': 'select', 'proxies': ['Auto', 'DIRECT'], 'use': ['input']},
            {'name': 'Auto', 'type': 'url-test', 'url': 'https://example.com/check', 'interval': 300,
             'tolerance': 50, 'lazy': True, 'use': ['input']}],
        'rule-providers': {'dom': {'type': 'http', 'behavior': 'domain', 'url': 'https://example.com/dom.yaml',
                                  'path': './ruleset/dom.yaml', 'interval': 3600}},
        'rules': ['DOMAIN,example.com,DIRECT', 'DOMAIN-SUFFIX,example.org,Proxy',
                  'IP-CIDR,10.0.0.0/8,DIRECT,no-resolve', 'IP-CIDR6,fc00::/7,DIRECT',
                  'RULE-SET,dom,Auto', 'GEOIP,CN,DIRECT,no-resolve', 'MATCH,Proxy']}}


class ProfilesTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.env = patch.dict(os.environ, {'OMNISUB_SITE_PROFILES': self.tmp.name})
        self.env.start()
        self.addCleanup(self.env.stop)

    def store(self, p=None):
        raw = json.dumps(p or profile(), ensure_ascii=False).encode()
        ref = 'site-' + hashlib.sha256(raw).hexdigest()[:24]
        path = Path(self.tmp.name) / (ref + '.json')
        path.write_bytes(raw)
        return ref, path

    def test_load_and_public_catalog(self):
        ref, path = self.store()
        self.assertEqual(sp.load(ref), profile())
        self.assertEqual(sp.catalog(), [{'id': ref, 'title': '站点模板', 'targets': ['clash', 'stash'], 'format': 1}])
        self.assertNotIn('config', str(sp.catalog()))
        path.write_bytes(b'{}')
        with self.assertRaisesRegex(ValueError, '校验'):
            sp.load(ref)

    def test_no_directory(self):
        with patch.dict(os.environ, {}, clear=True):
            self.assertEqual(sp.catalog(), [])
            with self.assertRaises(ValueError):
                sp.load('site-' + '0' * 24)
        os.environ['OMNISUB_SITE_PROFILES'] += '/absent'
        self.assertEqual(sp.catalog(), [])

    def test_paths_are_not_refs(self):
        for ref in ['../secret', '/etc/passwd', 'https://example.com', 'site-' + '0' * 25, None]:
            with self.subTest(ref=ref), self.assertRaises(ValueError):
                sp.load(ref)

    def test_symlink_rejected(self):
        ref, path = self.store()
        real = path.with_suffix('.source')
        path.rename(real)
        path.symlink_to(real)
        with self.assertRaises(ValueError):
            sp.load(ref)

    def test_render_preserves_fields_and_renames_groups_only(self):
        nodes = [{'name': 'Proxy', 'type': 'vless', 'server': 'example.com', 'uuid': 'synthetic-id',
                  'reality-opts': {'public-key': 'synthetic-key'}, 'network': 'xhttp'},
                 {'name': 'Auto', 'type': 'hysteria2', 'password': 'synthetic-secret', 'ports': '1000-1002'}]
        p = profile()
        before = copy.deepcopy(p)
        result = yaml.safe_load(sp.render(p, yaml.safe_dump({'proxies': nodes, 'rules': ['MATCH,REJECT']})))
        self.assertEqual(result['proxies'], nodes)
        self.assertEqual(p, before)
        g, auto = result['proxy-groups']
        self.assertNotIn(g['name'], ['Proxy', 'Auto'])
        self.assertNotIn(auto['name'], ['Proxy', 'Auto'])
        self.assertEqual(g['proxies'], [auto['name'], 'DIRECT', 'Proxy', 'Auto'])
        self.assertEqual(auto['proxies'], ['Proxy', 'Auto'])
        self.assertEqual(result['rules'][-1], 'MATCH,' + g['name'])
        self.assertNotIn('use', g)
        self.assertNotIn('proxy-providers', result)
        self.assertEqual(len(result['rules']), len(p['config']['rules']))
        self.assertEqual(sp.summarize(p), p['config']['rules'])

    def test_invalid_profiles(self):
        mutations = [
            lambda p: p.update(targets=[{}]),
            lambda p: p.update(format=True),
            lambda p: p['config'].update(script='bad'),
            lambda p: p['config']['proxy-groups'][0].update(proxies=['Missing']),
            lambda p: p['config']['proxy-groups'][1].update(proxies=['Proxy']),
            lambda p: p['config']['proxy-groups'][1].update(url='http://example.com'),
            lambda p: p['config']['proxy-groups'][1].update(url='https://user:pass@example.com'),
            lambda p: p['config']['proxy-groups'][1].update(interval=True),
            lambda p: p['config']['proxy-groups'][0].update(use=['remote']),
            lambda p: p['config']['rule-providers']['dom'].update(path='./ruleset/../secret'),
            lambda p: p['config']['rule-providers']['dom'].update(behavior='classical'),
            lambda p: p['config']['rules'].append('MATCH,DIRECT'),
            lambda p: p['config']['rules'].__setitem__(0, 'IP-CIDR,bad,DIRECT'),
            lambda p: p['config']['rules'].__setitem__(0, 'RULE-SET,missing,DIRECT'),
            lambda p: p['config']['rules'].__setitem__(0, 'DOMAIN,example.com,Missing'),
        ]
        for mutate in mutations:
            p = profile()
            mutate(p)
            with self.subTest(mutate=mutate), self.assertRaises(ValueError):
                sp.summarize(p)

    def test_invalid_output_no_credentials_in_errors(self):
        for raw in [b'bad: [', b'{}', b'proxies: []', b'proxies: [{}]',
                    yaml.safe_dump({'proxies': [{'name': 'a', 'type': 'ss'}], 'proxy-providers': {'x': {}}}),
                    yaml.safe_dump({'proxies': [{'name': 'a', 'type': 'ss'}, {'name': 'a', 'type': 'ss'}]}),
                    b'x' * 3000001]:
            with self.subTest(raw_length=len(raw)), self.assertRaises(ValueError) as cm:
                sp.render(profile(), raw)
            self.assertNotIn('synthetic-secret', str(cm.exception))
            self.assertNotIn(self.tmp.name, str(cm.exception))

    def test_limits(self):
        ref, path = self.store()
        path.write_bytes(b'x' * (sp.MAX_BYTES + 1))
        with self.assertRaises(ValueError):
            sp.load(ref)
        p = profile()
        p['config']['rules'] = ['DOMAIN,example.com,DIRECT'] * 2048 + ['MATCH,Proxy']
        with self.assertRaises(ValueError):
            sp.summarize(p)


if __name__ == '__main__':
    unittest.main()

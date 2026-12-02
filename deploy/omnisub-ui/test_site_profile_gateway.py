"""Synthetic default issuance/refresh regressions; source override supports isolated review."""
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

# Point at a candidate checkout without copying its modules or modifying that checkout.
sys.path.insert(0, os.environ.get('OMNISUB_GATEWAY_TEST_SOURCE', str(Path(__file__).parent)))
import hosted_gateway as gateway
import rules_center as center
from cryptography.fernet import Fernet
import yaml


class SiteProfileGatewayTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        (root / 'link-key').write_bytes(Fernet.generate_key())
        self.env = patch.dict(os.environ, {
            'OMNISUB_RULES_DB': str(root / 'rules.sqlite3'),
            'OMNISUB_SITE_PROFILES': str(root / 'profiles'),
            'OMNISUB_LINK_KEY_FILE': str(root / 'link-key'),
            'OMNISUB_ADMIN_PIN': '314159', 'PUBLIC_HOST': 'stage.test',
        })
        self.env.start()
        self.addCleanup(self.env.stop)
        (root / 'profiles').mkdir()
        self.client = gateway.app.test_client()
        self.base = 'https://stage.test'
        self.headers = {'Origin': self.base}
        self.nodes = [{'name': 'synthetic-node', 'type': 'ss', 'server': 'example.com',
                       'port': 443, 'cipher': 'aes-128-gcm', 'password': 'synthetic-password'}]
        self.raw = yaml.safe_dump({'proxies': self.nodes, 'proxy-groups': [
            {'name': 'Proxy', 'type': 'select', 'proxies': ['synthetic-node', 'DIRECT']}],
            'rules': ['MATCH,Proxy']}).encode()
        inspect = patch.object(gateway, 'inspect_sources', return_value=(['https://example.com/synthetic'], 1, []))
        inspect.start()
        self.addCleanup(inspect.stop)
        engine = patch.object(gateway, 'request_engine', return_value=self.raw)
        self.engine = engine.start()
        self.addCleanup(engine.stop)

    def post(self, path, data):
        return self.client.post(path, json=data, base_url=self.base, headers=self.headers)

    def get(self, path):
        return self.client.get(path, base_url=self.base)

    def login(self):
        response = self.post('/api/admin/unlock', {'pin': '314159'})
        self.assertEqual(response.status_code, 200, response.json)
        self.headers['X-CSRF-Token'] = response.json['csrf']

    def store(self, title, action):
        p = {'format': 1, 'title': title, 'targets': ['clash', 'stash'], 'config': {
            'mode': 'rule', 'proxy-groups': [{'name': 'Site', 'type': 'select', 'use': ['input']}],
            'rules': ['DOMAIN-SUFFIX,example.org,' + action, 'MATCH,Site']}}
        raw = json.dumps(p, ensure_ascii=False).encode()
        ref = 'site-' + hashlib.sha256(raw).hexdigest()[:24]
        (Path(os.environ['OMNISUB_SITE_PROFILES']) / (ref + '.json')).write_bytes(raw)
        return ref

    def choose(self, ref):
        r = self.post('/api/admin/rules/' + ref, {'action': 'default', 'revision': 0})
        self.assertEqual(r.status_code, 200, r.json)
        self.assertTrue(r.json['item']['is_default'])
        rows = self.get('/api/rules').json['items']
        selected = next(x for x in rows if x['id'] == ref)
        self.assertTrue(selected['is_default'])
        self.assertTrue(selected['site_profile'])
        self.assertNotIn('config', selected)

    def issue(self, **extra):
        r = self.post('/api/links', {'target':'clash','sources':'synthetic-source',**extra})
        self.assertEqual(r.status_code, 200, r.json)
        decoded = json.loads(gateway.link_seal().decrypt(r.json['path'].split('/s/', 1)[1].encode()))
        return r.json['path'], decoded

    def feed(self, path):
        r = self.get(path)
        self.assertEqual(r.status_code, 200, r.json)
        doc = yaml.safe_load(r.data)
        self.assertEqual(doc['proxies'], self.nodes)
        return doc

    def test_browser_text_and_explicit_download_deliver_same_configuration(self):
        path, _ = self.issue(options={'filename':'我的节点'})
        for path in (path, '/sub?url=synthetic-source&target=clash'):
            sep = '&' if '?' in path else '?'
            inline, download = self.get(path), self.get(path+sep+'download=1')
            self.assertEqual((inline.status_code,download.status_code),(200,200))
            self.assertEqual(inline.data, download.data)
            self.assertEqual(inline.data, self.raw)
            for response, mode in ((inline,'inline'),(download,'attachment')):
                self.assertEqual(response.mimetype,'text/plain')
                self.assertEqual(response.headers['X-Content-Type-Options'],'nosniff')
                self.assertEqual(response.headers['Cache-Control'],'no-store')
                self.assertTrue(response.headers['Content-Disposition'].startswith(mode+';'))
                if sep=='?':
                    self.assertIn("filename*=UTF-8''%E6%88%91%E7%9A%84",response.headers['Content-Disposition'])

    def test_stash_node_only_strips_engine_skeleton_and_diagnosis_reflects_actual_output(self):
        path,_=self.issue(target='stash',list=True)
        self.assertEqual(yaml.safe_load(self.get(path).data), {'proxies':self.nodes})
        report=self.post('/api/links',dict(target='stash',sources='synthetic-source',list=True,action='diagnose')).json
        self.assertEqual((report['output_mode'],report['by_protocol']),('node_list',{'ss':1}))
        self.assertNotIn('template_title',report)
        self.login()
        ref=self.store('完整配置','REJECT')
        for action in ('diagnose','convert'):
            reply=self.post('/api/links',dict(target='stash',sources='synthetic-source',template=ref,action=action))
            self.assertEqual(reply.status_code,200,reply.json)
            self.assertEqual((reply.json['output_mode'],reply.json['template_title']),('config','完整配置'))
            if action=='convert':
                self.assertIn('DOMAIN-SUFFIX,example.org,REJECT',self.feed(reply.json['path'])['rules'])

    def test_admin_switch_pins_issued_version_and_preserves_old_tokens(self):
        self.login()
        old_path, old = self.issue()
        self.assertNotIn('template', old)
        v1 = self.store('Synthetic v1', 'DIRECT')
        v2 = self.store('Synthetic v2', 'REJECT')
        self.choose(v1)
        p1, d1 = self.issue()
        self.assertEqual(d1['template'], v1)
        self.assertIn('DOMAIN-SUFFIX,example.org,DIRECT', self.feed(p1)['rules'])
        self.choose(v2)
        p2, d2 = self.issue()
        self.assertEqual(d2['template'], v2)
        self.assertIn('DOMAIN-SUFFIX,example.org,REJECT', self.feed(p2)['rules'])
        self.assertIn('DOMAIN-SUFFIX,example.org,DIRECT', self.feed(p1)['rules'])
        self.assertEqual(self.feed(old_path)['rules'], ['MATCH,Proxy'])
        self.assertNotIn('template', gateway.recipe(old, archived=True))

    def test_stash_uses_same_pinned_template_without_altering_nodes(self):
        self.login()
        ref = self.store('Synthetic Stash', 'DIRECT')
        self.choose(ref)
        r = self.post('/api/links', {'target': 'stash', 'sources': 'synthetic-source'})
        self.assertEqual(r.status_code, 200, r.json)
        decoded = json.loads(gateway.link_seal().decrypt(r.json['path'].split('/s/')[1].encode()))
        self.assertEqual(decoded['template'], ref)
        self.assertIn('DOMAIN-SUFFIX,example.org,DIRECT', self.feed(r.json['path'])['rules'])

    def test_explicit_legacy_templates_bypass_current_default(self):
        self.login()
        self.choose(self.store('Synthetic', 'REJECT'))
        for legacy in ['default', 'direct', 'lan']:
            with self.subTest(template=legacy):
                path, decoded = self.issue(template=legacy)
                self.assertEqual(decoded.get('template', 'default'), legacy)
                self.feed(path)
                expected = gateway.template_paths[legacy]
                self.assertEqual(self.engine.call_args.args[0]['config'], expected)

    def test_node_lists_and_unsupported_client_bypass_site_renderer(self):
        self.login()
        ref = self.store('Synthetic', 'REJECT')
        self.choose(ref)
        with patch.object(gateway.site_profiles, 'render', wraps=gateway.site_profiles.render) as render:
            path, d = self.issue(list=True)
            self.assertNotIn('template', d)
            self.feed(path)
            r = self.post('/api/links', {'target': 'clashr', 'sources': 'synthetic-source'})
            self.assertEqual(r.status_code, 200, r.json)
            decoded = json.loads(gateway.link_seal().decrypt(r.json['path'].split('/s/')[1].encode()))
            self.assertNotIn('template', decoded)
            self.feed(r.json['path'])
            render.assert_not_called()
        for extra in [{'target': 'clash', 'list': True}, {'target': 'clashr'}]:
            r = self.post('/api/links', dict(sources='synthetic-source', template=ref, **extra))
            self.assertEqual(r.status_code, 422)

    def test_reset_to_builtin_default_only_changes_new_issuance(self):
        self.login()
        ref = self.store('Synthetic', 'DIRECT')
        self.choose(ref)
        issued, d = self.issue()
        self.assertEqual(d['template'], ref)
        r = self.post('/api/admin/rules/default', {'action': 'default', 'revision': 0})
        self.assertEqual(r.status_code, 200, r.json)
        self.assertTrue(r.json['item']['is_default'])
        _, new = self.issue()
        self.assertNotIn('template', new)
        self.assertIn('DOMAIN-SUFFIX,example.org,DIRECT', self.feed(issued)['rules'])
        self.assertEqual(center.preferred_template('clash'), 'default')

    def test_default_requires_admin_and_csrf(self):
        ref = self.store('Synthetic', 'DIRECT')
        self.assertEqual(self.post('/api/admin/rules/' + ref, {'action': 'default', 'revision': 0}).status_code, 401)
        self.login()
        del self.headers['X-CSRF-Token']
        self.assertEqual(self.post('/api/admin/rules/' + ref, {'action': 'default', 'revision': 0}).status_code, 403)
        self.assertEqual(center.preferred_template('clash'), 'default')


if __name__ == '__main__':
    unittest.main()

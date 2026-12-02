"""Synthetic private profile authorization; never loads deployed profiles."""
import test_site_profile_gateway as fixtures
from unittest.mock import patch
import json
import os
import unittest
import yaml
import hosted_gateway as gateway
import rules_center as center


class PrivateTemplateTest(unittest.TestCase):
    post = fixtures.SiteProfileGatewayTest.post
    get = fixtures.SiteProfileGatewayTest.get
    login = fixtures.SiteProfileGatewayTest.login
    def setUp(self):
        fixtures.SiteProfileGatewayTest.setUp(self)
        self.key = 'site-' + 'a' * 24
        self.profile = dict(format=2, title='Restricted synthetic', targets=['clash'],
                            config={'secret-rule': 'synthetic'}, locked=True, sort_order=0)
        self.patcher = patch.object(center, 'site_profile', return_value=self.profile)
        self.patcher.start()
        self.addCleanup(self.patcher.stop)
        def render(profile, raw):
            document = yaml.safe_load(raw)
            document['proxies'].append(dict(self.nodes[0], name='fixed synthetic'))
            return yaml.safe_dump(document).encode()
        p = patch.object(gateway.site_profiles, 'render', side_effect=render)
        self.render = p.start()
        self.addCleanup(p.stop)
        self.data = dict(target='clash', sources='https://example.com/synthetic', template=self.key)

    def test_private_authorization_and_epoch(self):
        for action in ('convert', 'diagnose', 'preview_sources'):
            response = self.post('/api/links', dict(self.data, action=action))
            self.assertEqual(response.status_code, 401, response.json)
        self.engine.assert_not_called()
        response = self.post('/api/links', dict(self.data, template_pin='314159'))
        self.assertEqual(response.status_code, 200, response.json)
        self.assertEqual(response.json['count'], 1)
        self.assertEqual(self.get('/api/admin/session').json['authenticated'], False)
        token = response.json['path'].split('/')[-1]
        decoded = json.loads(gateway.link_seal().decrypt(token.encode()))
        self.assertNotIn('template_pin', decoded)
        self.assertNotIn('314159', json.dumps(decoded))
        self.assertEqual(self.get(response.json['path']).status_code, 200)
        with patch.dict(os.environ, OMNISUB_ADMIN_PIN='271828'):
            self.assertEqual(self.get(response.json['path']).status_code, 422)
        with patch.dict(os.environ, OMNISUB_ADMIN_PIN=''):
            self.assertEqual(self.get(response.json['path']).status_code, 422)

    def test_legacy_encrypted_link_cannot_unlock_profile(self):
        token = gateway.link_seal().encrypt(json.dumps(self.data).encode()).decode()
        self.assertEqual(self.get('/s/' + token).status_code, 422)
        self.engine.assert_not_called()

    def test_pin_origin_and_shared_rate_limits(self):
        response = self.client.post('/api/links', json=dict(self.data,template_pin='314159'), base_url=self.base)
        self.assertEqual(response.status_code,403)
        for _ in range(5):
            self.assertEqual(self.post('/api/links',dict(self.data,template_pin='000000')).status_code,401)
        self.assertEqual(self.post('/api/admin/unlock',{'pin':'314159'}).status_code,429)

    def test_public_metadata(self):
        with patch.object(center.profiles,'catalog',return_value=[dict(id=self.key)]):
            response = self.get('/api/rules')
        self.assertEqual(response.status_code,200,response.json)
        item = response.json['items'][0]
        self.assertEqual(item['id'],self.key)
        self.assertTrue(item['locked'])
        self.assertNotIn('secret-rule',json.dumps(response.json))

    def test_restricted_default_rejected(self):
        self.login()
        response = self.post('/api/admin/rules/'+self.key,dict(action='default', revision=0))
        self.assertEqual(response.status_code,422)

    def test_missing_pin_does_not_consume_attempts(self):
        for _ in range(8):
            self.assertEqual(self.post('/api/links', self.data).status_code, 401)
        with center.db() as c:
            self.assertEqual(c.execute('SELECT count(*) FROM attempts').fetchone()[0], 0)
        self.assertEqual(self.post('/api/links', dict(self.data,template_pin='314159')).status_code,200)

    def test_refresh_uses_read_transaction_and_does_not_create_epoch(self):
        response = self.post('/api/links',dict(self.data,template_pin='314159'))
        with patch.object(center,'db',wraps=center.db) as connection:
            self.assertEqual(self.get(response.json['path']).status_code,200)
        self.assertEqual(connection.call_args_list, [unittest.mock.call()])
        with center.db(True) as c:
            c.execute("DELETE FROM private_kv WHERE k='admin-salt'")
        self.assertEqual(self.get(response.json['path']).status_code,422)
        with center.db() as c:
            self.assertIsNone(c.execute("SELECT v FROM private_kv WHERE k='admin-salt'").fetchone())

    def test_catalog_only_enumerates_profiles_once_and_keeps_generic_sub(self):
        metadata = dict(id=self.key,title=self.profile['title'],targets=['clash'],format=2,locked=True)
        with patch.dict(os.environ,OMNISUB_SITE_CATALOG_ONLY='1'), patch.object(center.profiles,'catalog',return_value=[metadata]) as catalog:
            response = self.get('/api/rules')
            self.assertEqual(response.status_code,200,response.json)
            catalog.assert_called_once_with()
            self.assertFalse({'default','direct','lan'} & {item['id'] for item in response.json['items']})
            self.assertEqual(self.post('/api/links',dict(self.data,template='default')).status_code,422)
            self.assertEqual(self.get('/sub?target=clash&url=https://example.com/synthetic').status_code,200)

    def test_preview_snapshot_contains_no_pin(self):
        with patch.object(gateway,'materialize',return_value=['synthetic']), patch.object(gateway,'build',return_value=(self.raw,1,[])), patch.object(gateway.snapshots,'put',return_value=('synthetic-snapshot',123)) as put:
            response = self.post('/api/links',dict(self.data,template_pin='314159',action='preview_sources'))
        self.assertEqual(response.status_code,200,response.json)
        self.assertNotIn('template_pin',json.dumps(put.call_args.args))
        self.assertNotIn('314159',json.dumps(put.call_args.args))

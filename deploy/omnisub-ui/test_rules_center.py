import os
import secrets
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from flask import Flask
import rules_center as rc

class RulesCenterTest(unittest.TestCase):
    def setUp(self):
        self.d=tempfile.TemporaryDirectory();self.addCleanup(self.d.cleanup)
        self.pin='%06d'%secrets.randbelow(1000000)
        env=patch.dict(os.environ,{'OMNISUB_RULES_DB':self.d.name+'/rules.db','OMNISUB_ADMIN_PIN':self.pin,'PUBLIC_HOST':'stage.test'})
        env.start();self.addCleanup(env.stop)
        self.app=Flask(__name__);self.app.register_blueprint(rc.bp);self.client=self.app.test_client()
        self.base='https://stage.test'
        self.h={'Origin':self.base}
        self.b={'rules':[{'type':'DOMAIN-SUFFIX','value':'example.com','action':'DIRECT'}],'fallback':'PROXY'}
    def get(self,path):return self.client.get(path,base_url=self.base)
    def post(self,path,data,headers=None):
        return self.client.post(path,json=data,base_url=self.base,headers=self.h if headers is None else headers)
    def login(self):
        r=self.post('/api/admin/unlock',{'pin':self.pin})
        self.assertEqual(r.status_code,200)
        cookie=r.headers['Set-Cookie'];self.assertTrue(all(k in cookie for k in ('HttpOnly','Secure','SameSite=Strict')))
        self.h['X-CSRF-Token']=r.json['csrf']
    def test_gate_and_expiration(self):
        self.assertEqual(self.get('/api/admin/rules').status_code,401)
        self.assertEqual(self.post('/api/admin/rules',{}).status_code,401)
        self.assertEqual(self.post('/api/admin/unlock',{'pin':self.pin},{}).status_code,403)
        self.login()
        self.assertEqual(self.post('/api/admin/rules',{}, {'Origin':self.base}).status_code,403)
        with rc.db(True) as c:c.execute('UPDATE auth SET seen=0')
        self.assertEqual(self.get('/api/admin/rules').status_code,401)
        self.login()
        with patch.dict(os.environ,{'OMNISUB_ADMIN_PIN':''}):
            self.assertFalse(self.get('/api/admin/session').json['configured'])
            self.assertEqual(self.get('/api/admin/rules').status_code,401)
            self.assertEqual(self.get('/api/rules').status_code,200)
        new_pin='%06d'%((int(self.pin)+1)%1000000)
        with patch.dict(os.environ,{'OMNISUB_ADMIN_PIN':new_pin}):self.assertEqual(self.get('/api/admin/rules').status_code,401)
        self.login();self.assertEqual(self.post('/api/admin/lock',{}).status_code,200)
        self.assertEqual(self.get('/api/admin/rules').status_code,401)
    def test_rate_limited(self):
        for _ in range(5):self.assertEqual(self.post('/api/admin/unlock',{'pin':'invalid'}).status_code,401)
        self.assertEqual(self.post('/api/admin/unlock',{'pin':self.pin}).status_code,429)
        self.assertEqual(self.get('/api/rules').status_code,200)
    def test_versioned_lifecycle(self):
        self.login()
        base='/api/admin/rules'
        form={'kind':'template','title':'Sample','body':self.b}
        item=self.post(base,dict(form,action='draft')).json['item'];key=item['id'];p=base+'/'+key
        self.assertNotIn(key,str(self.get('/api/rules').json))
        item=self.post(p,dict(form,action='publish',revision=1)).json['item']
        self.assertEqual(item['version'],1)
        self.assertEqual(self.post(p,dict(form,action='draft',revision=1)).status_code,409)
        self.assertEqual(self.post('/api/admin/test',{'body':self.b,'input':'notexample.com'}).json['index'],None)
        self.assertEqual(self.post('/api/admin/test',{'body':self.b,'input':'a.example.com'}).json['index'],0)
        item=self.post(p,{'action':'default','revision':2}).json['item'];self.assertTrue(item['is_default'])
        item=self.post(p,dict(form,title='V2',action='publish',revision=3)).json['item']
        self.assertEqual(len(item['history']),2)
        item=self.post(p,dict(action='delete',revision=4)).json['item']
        self.assertNotIn(key,str(self.get('/api/rules').json));self.assertEqual(rc.resolve(key+'@1','template',True),self.b)
        with self.assertRaises(rc.RuleError):rc.resolve(key+'@1','template')
        self.assertFalse(self.post(p,dict(action='restore',revision=5)).json['item']['deleted'])
        self.assertNotIn('draft',self.get('/api/rules').get_data(as_text=True))
    def test_renaming_preset(self):
        self.login()
        doc={'mode':'smart','version':'smart-v1','keep_words':['AI'],'keep_multiplier':True}
        x=self.post('/api/admin/rules',{'kind':'rename','action':'publish','title':'X','body':doc}).json['item']
        self.assertEqual(rc.resolve(x['id']+'@1','rename'),doc)

class TemplateYamlTest(RulesCenterTest):
    def test_yaml_roundtrip_sources_and_old_versions(self):
        self.login()
        source='# handwritten comment\n'+rc.template_yaml(self.b)
        p='/api/admin/rules'
        item=self.post(p,dict(kind='template',action='publish',title='YAML',template_yaml=source)).json['item']
        key=item['id'];p+='/'+key
        self.assertEqual(item['template_yaml'],source)
        self.assertEqual(rc.resolve(key+'@1','template'),self.b)
        draft='# draft\n'+source
        item=self.post(p,dict(action='draft',revision=1,title='Draft',template_yaml=draft)).json['item']
        self.assertEqual(item['template_yaml'],source)
        self.assertEqual(item['draft']['template_yaml'],draft)
        self.assertEqual(self.post('/api/admin/test',{'template_yaml':source,'input':'example.com'}).json['action'],'DIRECT')
        item=self.post(p,dict(action='publish',revision=2,title='Legacy JSON',body=self.b)).json['item']
        self.assertEqual(item['version'],2)
        self.assertEqual(item['history'][1]['template_yaml'],source)
        self.assertEqual(rc.parse_template_yaml(item['template_yaml']),self.b)
        self.assertEqual(rc.resolve(key+'@1','template'),rc.resolve(key+'@2','template'))
        for key in ('default','direct','lan'):
            item=self.get('/api/admin/rules/'+key).json['item']
            self.assertEqual(rc.parse_template_yaml(item['template_yaml']),item['body'])
            doc=rc.yaml.safe_load(item['template_yaml'])['custom']
            self.assertEqual(doc['proxy_groups'][0]['name'],'Proxy')
            self.assertEqual(doc['rulesets'][-1],dict(rule='FINAL',group='DIRECT' if key=='direct' else 'Proxy'))
        self.assertNotIn('template_yaml',self.get('/api/rules').get_data(as_text=True))

    def test_inline_ipv6_final_and_rejections(self):
        body=dict(rules=[dict(type='IP-CIDR6',value='fc00::/7',action='DIRECT')],fallback='REJECT')
        text=rc.template_yaml(body)
        self.assertEqual(rc.parse_template_yaml(text),body)
        self.assertEqual(rc.parse_template_yaml(text.replace('name: Proxy','name: PROXY')),body)
        self.assertEqual(rc.parse_template_yaml(text.replace('FINAL','MATCH')),body)
        bad=[text.replace('group: DIRECT','group: Unknown'),text.replace('rule: FINAL','rule: FINAL,REJECT'),text.replace('rule: IP-CIDR6,fc00::/7,no-resolve','ruleset: https://example.com/rules'),text.replace('overwrite_original_rules: true','overwrite_original_rules: false'),text.replace('rulesets:', 'import: file.txt\n  rulesets:'),'rules: []',text+'custom: {}\n',text.replace('group: REJECT','group: [REJECT]'),text.replace('rulesets:','rulesets: &r\n  other: *r\n  unused:')]
        bad.extend(['custom: '+('['*50)+(']'*50), 'custom: [abc'])
        for source in bad:
            with self.subTest(source=source), self.assertRaises(rc.RuleError):rc.parse_template_yaml(source)

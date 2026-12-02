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

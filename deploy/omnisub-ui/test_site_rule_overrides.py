import copy
import json
import os
import sqlite3
import sys
import types
import unittest
from unittest.mock import patch
import yaml
import rules_center as rc
import site_rule_overrides as sr
from test_rules_center import RulesCenterTest

KEY='site-'+'a'*24
PREFIX=['DOMAIN-SUFFIX,google.example,Google 美国','DOMAIN-SUFFIX,ggpht.example,Google 美国']

def profile(locked=False):
    cfg={'mode':'rule','proxy-groups':[{'name':'业务','type':'select','proxies':['DIRECT']},{'name':'Google 美国','type':'select','proxies':['REJECT']}], 'rules':PREFIX+['DOMAIN-SUFFIX,business.example,业务','MATCH,业务']}
    p=dict(format=1,title='Synthetic',targets=['clash','stash'],config=cfg)
    if locked:
        p.update(format=2,targets=['clash'],locked=True,sort_order=0)
        cfg['proxies']=[dict(name='固定',type='ss',server='127.0.0.1',port=99,password='SYNTHETIC-SECRET')]
    return p

class SiteRulesTest(RulesCenterTest):
    def setUp(self):
        super().setUp()
        self.profile=profile(True)
        for mock in (patch.object(rc.profiles,'load',side_effect=lambda key:copy.deepcopy(self.profile) if key==KEY else (_ for _ in ()).throw(ValueError('missing'))),patch.object(rc.profiles,'catalog',return_value=[dict(id=KEY)]),patch.dict(sys.modules,{'site_egress':types.SimpleNamespace(_PREFIX=tuple(PREFIX))})):
            mock.start();self.addCleanup(mock.stop)
        self.path='/api/admin/rules/'+KEY
    def text(self,policy='DIRECT'):
        return yaml.safe_dump(dict(custom=dict(rulesets=[dict(rule='DOMAIN-SUFFIX,new.example',group=policy),dict(rule='FINAL',group='业务')])) ,allow_unicode=True)
    def save(self,revision=0,**extra):
        return self.post(self.path,dict(action='publish',revision=revision,template_yaml=self.text(),**extra))
    def test_private_admin_only_and_no_secrets(self):
        self.assertEqual(self.get(self.path).status_code,401)
        public=self.get('/api/rules').get_data(as_text=True)
        for value in ('SYNTHETIC-SECRET','google.example','business.example','template_yaml','editable_groups'):
            self.assertNotIn(value,public)
        self.login()
        result=self.get(self.path).json['item']
        self.assertEqual(result['protected_rules'],PREFIX)
        self.assertNotIn('google.example',result['template_yaml'])
        self.assertNotIn('SYNTHETIC-SECRET',json.dumps(result))
        self.assertEqual(self.post(self.path,dict(action='publish',revision=0,template_yaml=self.text()),{'Origin':self.base}).status_code,403)
    def test_publish_restore_old_reference_and_conflict(self):
        self.login();original=rc.site_profile(KEY)
        result=self.save();self.assertEqual(result.status_code,200,result.json)
        ref=result.json['item']['ref'];self.assertEqual(ref,KEY+'@1')
        self.assertEqual(rc.site_profile(KEY),original)
        edited=rc.site_profile(ref)
        self.assertEqual(edited['config']['rules'],PREFIX+['DOMAIN-SUFFIX,new.example,DIRECT','MATCH,业务'])
        for key in original['config']:
            if key!='rules':self.assertEqual(original['config'][key],edited['config'][key])
        self.assertEqual(self.save().status_code,409)
        restored=self.post(self.path,dict(action='restore',revision=1))
        self.assertEqual(restored.status_code,200,restored.json)
        self.assertEqual(rc.site_profile(KEY+'@2'),original)
        self.assertEqual(rc.site_profile(ref),edited)
        self.assertEqual(len(restored.json['item']['history']),2)
        self.assertEqual(self.post(self.path,dict(action='default',revision=2)).status_code,422)
        with sr.db() as con:
            payload=''.join(row[0] for row in con.execute('SELECT rules FROM overlays'))
        self.assertNotIn('SYNTHETIC-SECRET',payload)
        self.assertNotIn('google.example',payload)
    def test_invalid_no_config_or_unknown_groups(self):
        self.login()
        sources=['rules: []',self.text('固定'),self.text('未知'),self.text().replace('new.example','google.com'),self.text()+'secret: abc\n','custom: {rulesets: &x [*x]}','custom: {rulesets: [], rulesets: []}',self.text().replace('FINAL','RULE-SET,missing')]
        for text in sources:
            with self.subTest(text=text):
                response=self.post(self.path,dict(action='publish',revision=0,template_yaml=text))
                self.assertEqual(response.status_code,422,response.json)
                self.assertNotIn('SYNTHETIC-SECRET',response.get_data(as_text=True))
        self.assertEqual(self.get(self.path).json['item']['revision'],0)
    def test_public_default_snapshots_current_revision(self):
        self.profile=profile()
        self.login();self.assertEqual(self.save().status_code,200)
        self.assertEqual(self.post(self.path,dict(action='default',revision=1)).status_code,200)
        self.assertEqual(rc.preferred_template('clash'),KEY+'@1')
        self.assertEqual(self.post(self.path,dict(action='restore',revision=1)).status_code,200)
        self.assertEqual(rc.preferred_template('clash'),KEY+'@2')
        self.assertEqual(rc.preferred_template('surge'),'default')
    def test_recipe_keeps_version_reference_and_lock(self):
        import hosted_gateway as gateway
        self.login();self.assertEqual(self.save().status_code,200)
        for ref in (KEY,KEY+'@1'):
            recipe=gateway.recipe(dict(target='clash',sources='https://input.example/sub',template=ref))
            self.assertEqual(recipe['template'],ref)
            self.assertTrue(rc.site_profile(recipe['template'])['locked'])
        with self.assertRaises(rc.RuleError):rc.site_profile(KEY+'@99')

    def test_real_concurrent_revision(self):
        import concurrent.futures
        def publish():
            try:
                sr.publish(KEY,self.profile,0,self.text(),'publish',rc.TemplateLoader,rc.profiles.validate)
                return 200
            except sr.OverlayError as error:return error.status
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            self.assertEqual(sorted(pool.map(lambda _:publish(),range(2))),[200,409])

if __name__=='__main__':unittest.main()

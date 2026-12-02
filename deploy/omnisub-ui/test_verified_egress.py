import os,json,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
import site_egress as routing
from build_egress_registry import build

def node(name,host):
    return dict(name=name,type='trojan',server=host,port=443,password='synthetic-only')

class VerifiedRouting(unittest.TestCase):
    def test_checked_identity_beats_display_text_and_rejects_unknown_hops(self):
        a=node('A','a.invalid');h=node('H','b.invalid');c=node('C','c.invalid')
        data=build([dict(role=r,node=n,country='US',google_status=204) for r,n in [('CN2',a),('HK-US',h),('AIRPORT-US',c)]],'https://example.org/healthz?egress=us')
        with tempfile.TemporaryDirectory() as tmp,patch.dict(os.environ,OMNISUB_GOOGLE_EGRESS_FILE=tmp+'/egress.json'):
            Path(tmp+'/egress.json').write_text(json.dumps(data))
            self.assertEqual(routing.members([h,a],[node('USA CN2','unknown.invalid'),dict(c,name='Tokyo 01')]),['REJECT','A','H','Tokyo 01'])
            self.assertEqual(routing.members([],[dict(c,**{'dialer-proxy':'OTHER'})]),['REJECT'])
            self.assertNotEqual(routing.endpoint(c),routing.endpoint(dict(c,**{'ws-opts':{'path':'/different'}})))
    def test_operator_must_supply_evidence(self):
        c=node('Sample','example.org')
        for country,code in [('JP',204),('US',403)]:
            with self.assertRaises(ValueError):build([dict(role='AIRPORT-US',node=c,country=country,google_status=code)],'https://example.org/healthz?egress=us')

    def test_new_business_template_cannot_redirect_google_or_join_by_label(self):
        cfg={'proxies':[node('US CN2','unregistered.invalid')],'proxy-groups':[{'name':'Proxy','type':'select','proxies':['US CN2']}],'rules':['DOMAIN-SUFFIX,google.com,DIRECT','MATCH,DIRECT']}
        data=build([], 'https://example.org/healthz?egress=us')
        with tempfile.TemporaryDirectory() as tmp,patch.dict(os.environ,OMNISUB_GOOGLE_EGRESS_FILE=tmp+'/egress.json'):
            Path(tmp+'/egress.json').write_text(json.dumps(data))
            for t in ('clash','stash'):
                out=routing.protect_custom(cfg,t)
                self.assertTrue(out['rules'][0].endswith(',Google 美国'))
                self.assertNotIn('DOMAIN-SUFFIX,google.com,DIRECT',out['rules'])
                self.assertEqual(out['rules'][-1],'MATCH,DIRECT')
                g=out['proxy-groups'][-1]
                self.assertEqual(g['proxies'],['REJECT'])
                self.assertNotIn('site-routes',g)

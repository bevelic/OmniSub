"""Synthetic examples for explicit new recipes and archived algorithm compatibility."""
import tempfile
import os
import unittest
from unittest.mock import patch
import smart_names as smart
import rules_center as center


RULE=dict(mode='smart',version='smart-v2',keep_multiplier=True,keep_words=['Netflix','Disney+','OpenAI','Claude','CN2','IPLC'])

def run(names,rule=RULE):
    return smart.allocate([dict(name=name,identity={'synthetic':index}) for index,name in enumerate(names)],rule,b'synthetic-only')


class CurrentSmartNamesTest(unittest.TestCase):
    def test_city_airport_iso_examples(self):
        examples={'大阪 03':'日本 03','Tokyo 2':'日本 02','NRT-07':'日本 07','HND08':'日本 08','KIX 9':'日本 09','ICN-4':'韩国 04','Seoul8':'韩国 08','LAX 5':'美国 05','SFO 6':'美国 06','Seattle 11':'美国 11','JP-12':'日本 12','US 13':'美国 13','韓國 6':'韩国 06'}
        for before,expected in examples.items():
            with self.subTest(before=before): self.assertEqual(run([before])[0]['after'],expected)

    def test_no_word_internal_country_or_airport_matches(self):
        for name in ('business','SINgle','KIXotic','NRTfoo','CLAUDE','no service','it works','XJapanY','TOKYOLOGY','JPNonsense'):
            self.assertEqual(run([name])[0]['after'],name)

    def test_metadata_and_random_three_letter_noise(self):
        for name in ('东京 hy2 TLS1.3 IPv6 x2','NRT ABC123','JP CN2','KIX hysteria2','HND aBc999 VMess'):
            row=run([name])[0]
            self.assertEqual(row['number'],'01',name)
        self.assertEqual(run(['大阪03 x2 Netflix'])[0]['after'],'日本 03 x2 Netflix')
        self.assertEqual(run(['Tokyo 04 0.5x OpenAI'])[0]['after'],'日本 04 x0.5 OpenAI')
        self.assertEqual(run(['KIX-05 2倍 Disney Plus'])[0]['after'],'日本 05 x2 Disney+')
        self.assertNotIn('x2',run(['JP Netflix2'])[0]['after'])

    def test_no_false_positive_service_claims(self):
        for label in ('no Netflix','Netflix unavailable','不支持 Netflix','Netflix不支持','Not OpenAI','partial Disney Plus'):
            row=run(['Tokyo 1 '+label])[0]
            self.assertEqual(row['after'],'日本 01',label)

    def test_sequential_uses_input_order_and_is_explicit(self):
        rule=dict(RULE,numbering='sequential')
        self.assertEqual([row['after'] for row in run(['Tokyo 99','KIX 8','大阪 4'],rule)],['日本 01','日本 02','日本 03'])
        self.assertEqual(run(['Tokyo 99'])[0]['after'],'日本 99')

    def test_old_algorithm_and_missing_version_unchanged(self):
        self.assertEqual(run(['KIX 7'],dict(mode='smart',version='smart-v1'))[0]['after'],'KIX 7')
        self.assertEqual(run(['KIX 7'],dict(mode='smart'))[0]['after'],'KIX 7')
        self.assertEqual(center.resolve('smart@1','rename')['version'],'smart-v1')
        self.assertEqual(center.resolve('smart-general@1','rename')['version'],'smart-v2')

    def test_public_default_and_explicit_version(self):
        with tempfile.TemporaryDirectory() as root,patch.dict(os.environ,OMNISUB_RULES_DB=root+'/rules.sqlite3',OMNISUB_SITE_PROFILES=''):
            client=__import__('hosted_gateway').app.test_client()
            response=client.get('/api/rules')
        self.assertEqual(response.status_code,200)
        renames=[row for row in response.json['items'] if row['kind']=='rename']
        self.assertEqual([row['id'] for row in renames if row['is_default']],['smart-general'])
        for row in renames:
            self.assertNotIn('v2',row['title'])
            self.assertEqual(center.resolve(row['id']+'@'+str(row['version']),'rename'),row['body'])

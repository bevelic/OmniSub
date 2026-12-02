"""Synthetic compiler tests and offline committed-snapshot acceptance checks."""
import importlib.util
import ipaddress
import json
from pathlib import Path
import unittest

HERE = Path(__file__).parent

def load(name):
    spec = importlib.util.spec_from_file_location(name, HERE / (name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

runtime = load('google_services')
compiler = load('sync_google_services')


class GoogleServiceRulesTests(unittest.TestCase):
    def test_recursive_compaction_and_exact_semantics(self):
        sources = {'root': b'include:child\ngoogle.com @ads\nfull:only.example.org\n',
                   'child': b'mail.google.com\nfull:accounts.google.com\nEXAMPLE.NET\n'}
        suffix, exact, hashes = compiler.compile_domains(sources.__getitem__, ('root',))
        self.assertEqual(suffix, ['example.net', 'google.com'])
        self.assertEqual(exact, ['only.example.org'])
        self.assertEqual(set(hashes), {'root', 'child'})

    def test_cycle_filtered_include_and_uncovered_regex_fail_closed(self):
        for sources in [{'root': b'include:child', 'child': b'include:root'},
                        {'root': b'include:child @cn'}, {'root': b'regexp:.*example.com'}]:
            with self.assertRaises(ValueError):
                compiler.compile_domains(sources.__getitem__, ('root',))

    def test_subtracts_all_customer_ranges_in_both_families(self):
        goog = {'prefixes': [{'ipv4Prefix': '192.0.2.0/24'}, {'ipv6Prefix': '2001:db8::/120'}]}
        cloud = {'prefixes': [{'ipv4Prefix': '192.0.2.0/26'}, {'ipv4Prefix': '192.0.2.128/25'},
                              {'ipv6Prefix': '2001:db8::/121'}, {'ipv6Prefix': '2001:db8::80/122'}]}
        result = compiler.service_networks(goog, cloud)
        self.assertEqual(result[4], ['192.0.2.64/26'])
        self.assertEqual(result[6], ['2001:db8::c0/122'])
        # A customer supernet must remove the owned subnet completely.
        self.assertEqual(compiler.service_networks(goog, {'prefixes': [{'ipv4Prefix': '192.0.0.0/16'}, {'ipv6Prefix': '2001:db8::/32'}]}), {4: [], 6: []})

    def test_offline_snapshot_is_serializable_independent_and_scoped(self):
        rules = runtime.routing_rules('Google 服务')
        self.assertEqual(len(rules), len(set(rules)))
        self.assertEqual(json.loads(json.dumps(rules)), rules)
        self.assertTrue(all(row.startswith(('DOMAIN,', 'DOMAIN-SUFFIX,', 'IP-CIDR,', 'IP-CIDR6,')) for row in rules))
        self.assertTrue(all(row.endswith(',no-resolve') for row in rules if row.startswith('IP-')))
        self.assertFalse(any('ASN' in row or 'MATCH,' in row for row in rules))
        rules.clear()
        self.assertTrue(runtime.routing_rules('Google'))
        self.assertFalse(any(row.startswith('IP-') for row in runtime.routing_rules('Google', include_ips=False)))
        for policy in ['', None, 'Google,DIRECT', 'Google\nMATCH', 'Google\t', 'Google\x7f']:
            with self.assertRaises(ValueError):
                runtime.routing_rules(policy)

    def test_archived_public_inputs_match_provenance_and_exclude_customer_space(self):
        snapshot = json.loads((HERE / 'google_services_snapshot.json').read_text())
        docs = {}
        for key in ('goog', 'cloud'):
            raw = (HERE / 'google_services_sources' / (key + '.json')).read_bytes()
            self.assertEqual(compiler.digest(raw), snapshot['metadata']['ip_sources'][key]['sha256'])
            docs[key] = json.loads(raw)
        def nets(key):
            return [ipaddress.ip_network(row.get('ipv4Prefix') or row['ipv6Prefix']) for row in docs[key]['prefixes']]
        owned, customers = nets('goog'), nets('cloud')
        for value in snapshot['ipv4'] + snapshot['ipv6']:
            network = ipaddress.ip_network(value)
            self.assertTrue(any(network.subnet_of(n) for n in owned if n.version == network.version), value)
            self.assertFalse(any(network.overlaps(n) for n in customers if n.version == network.version), value)

    def test_snapshot_core_services_ads_and_dns(self):
        snapshot = json.loads((HERE / 'google_services_snapshot.json').read_text())
        def covers(domain):
            return domain in snapshot['exact'] or any(domain == d or domain.endswith('.' + d) for d in snapshot['suffix'])
        for domain in ['google.com', 'google.cn', 'googleapis.com', 'googleadservices.com', 'doubleclick.net',
                       'play.google.com', 'play-fe.googleapis.com', 'pay.google.com', 'gemini.google.com',
                       'antigravity.google', 'antigravity-pa.googleapis.com', 'daily-cloudcode-pa.googleapis.com',
                       'youtube.com', 'googlevideo.com', 'xn--ngstr-lra8j.com', 'fonts.gstatic.com']:
            self.assertTrue(covers(domain), domain)
        self.assertFalse(covers('notgoogle.example'))
        for address in ['8.8.8.8', '8.8.4.4', '2001:4860:4860::8888', '2001:4860:4860::8844']:
            ip = ipaddress.ip_address(address)
            self.assertTrue(any(ip in ipaddress.ip_network(n) for n in snapshot['ipv4' if ip.version == 4 else 'ipv6']), address)
        self.assertEqual(snapshot['metadata']['domain_revision'], compiler.REVISION)
        self.assertEqual(snapshot['metadata']['metacubex_comparison']['result'], 'all domain rules covered; data not copied')


if __name__ == '__main__':
    unittest.main()

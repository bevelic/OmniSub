import base64
import copy
import unittest
from urllib.parse import unquote, urlsplit
import yaml
import stash_input as si


def encoded(nodes, **extra):
    return si.PREFIX + base64.b64encode(yaml.safe_dump(dict(proxies=nodes, **extra), allow_unicode=True).encode()).decode()


def trojan(**extra):
    return dict(type='trojan', name='Example TCP', server='node.example.org', password='offline', port=443, sni='example.net', **extra)


class StashInputTest(unittest.TestCase):
    def test_plain_tcp_equivalent_uri(self):
        node = trojan()
        before = copy.deepcopy(node)
        result = si.for_stash_profile([encoded([node])])
        self.assertEqual(result, ['trojan://offline@node.example.org:443?sni=example.net#Example%20TCP'])
        self.assertEqual(node, before)
        node['network'] = 'tcp'
        self.assertEqual(si.for_stash_profile([encoded([node])]), result)

    def test_order_and_unsupported_fields_preserved(self):
        a = {'name': 'A', 'type': 'ss', 'server': 'example.org', 'password': 'secret'}
        b = trojan(network='ws')
        c = trojan(); c['name'] = '末尾 | # % 名称'
        d = trojan(); d['skip-cert-verify'] = False
        parts = ['https://example.org/sub', encoded([a, b, trojan(), c, d, copy.deepcopy(a)]), 'ss://original']
        original = list(parts)
        result = si.for_stash_profile(parts)
        self.assertEqual(result[0], parts[0])
        self.assertEqual(result[-1], parts[-1])
        self.assertEqual(len(result), 6)
        self.assertEqual(yaml.safe_load(base64.b64decode(result[1][len(si.PREFIX):]))['proxies'], [a, b])
        self.assertEqual(unquote(urlsplit(result[3]).fragment), c['name'])
        self.assertEqual(yaml.safe_load(base64.b64decode(result[4][len(si.PREFIX):]))['proxies'], [d, a])
        self.assertEqual(parts, original)

    def test_unknown_tls_and_ambiguous_values_take_original_path(self):
        variants = [{'tls': True}, {'skip-cert-verify': False}, {'client-fingerprint': ''}, {'alpn': ['h2']},
                    {'network': 'grpc'}, {'password': 'a:b'}, {'password': 'a%20b'}, {'password': 'a@b'},
                    {'password': ''}, {'server': 'example.org/path'}, {'server': '127.0.0.999'},
                    {'server': '2001:db8::1%zone'}, {'server': 'bad host'}, {'sni': ''},
                    {'port': True}, {'port': '443'}, {'port': 65536}, {'name': 'a\nb'}]
        for fields in variants:
            node = trojan(); node.update(fields)
            part = encoded([node])
            with self.subTest(fields=fields):
                self.assertEqual(si.for_stash_profile([part]), [part])

    def test_ipv6_and_absent_sni(self):
        node = trojan(); node['server'] = '2001:db8::1'; del node['sni']
        self.assertEqual(si.for_stash_profile([encoded([node])]), ['trojan://offline@[2001:db8::1]:443#Example%20TCP'])

    def test_other_data_unchanged(self):
        parts = ['data:text/plain,anything', si.PREFIX + 'invalid!',
                 si.PREFIX + base64.b64encode(b'bad: [').decode(),
                 encoded([trojan()], **{'proxy-providers': {}}), encoded([]), 'trojan://existing']
        self.assertEqual(si.for_stash_profile(parts), parts)

    def test_limits(self):
        for parts in [['x' * (si.MAX_BYTES + 1)], ['a'] * 513, [None]]:
            with self.assertRaises(ValueError):
                si.for_stash_profile(parts)
        nodes = [trojan() for _ in range(512)]
        self.assertEqual(len(si.for_stash_profile([encoded(nodes)])), 512)


if __name__ == '__main__':
    unittest.main()

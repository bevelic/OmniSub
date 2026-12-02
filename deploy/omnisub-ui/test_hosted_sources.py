"""Offline tests for legacy subscription addresses and the outbound transport."""
import base64
import os
import ssl
import unittest
from unittest.mock import MagicMock, patch

import yaml
import hosted_gateway as gw


NODE = "trojan://fixture@node.example.org:443#Sample"


class HostedSourcesTest(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.dict(os.environ, PUBLIC_HOST="converter.example.org"))
        self.dns = self.enterContext(patch.object(gw.socket, "getaddrinfo", return_value=[(0, 0, 0, "", ("93.184.216.34", 443))]))
        self.tls = self.enterContext(patch.object(gw.http.client, "HTTPSConnection"))
        self.plain = self.enterContext(patch.object(gw.http.client, "HTTPConnection", side_effect=AssertionError("plaintext fetch")))
        self.res = self.tls.return_value.getresponse.return_value
        self.res.status = 200
        self.res.read.return_value = NODE.encode()

    def test_legacy_input_preserves_signed_path_uses_tls_and_pinned_port(self):
        path = "/v%2F1?a=A+B&a=%2b&empty="
        with patch.object(gw.socket, "create_connection") as connect:
            for authority in ("feed.example.org", "feed.example.org:80"):
                parts, count, _ = gw.inspect_sources("HTTP://" + authority + path + "#ignore")
                self.assertEqual((parts,count), ([NODE],1))
                self.dns.assert_called_with("feed.example.org",443,type=gw.socket.SOCK_STREAM)
                args, kwargs = self.tls.call_args
                self.assertEqual(args[0], "feed.example.org")
                self.assertTrue(kwargs["context"].check_hostname)
                self.tls.return_value._create_connection(("ignored",80), 3)
                connect.assert_called_with(("93.184.216.34",443), 3)
                self.assertEqual(self.tls.return_value.request.call_args.args, ("GET",path))

    def test_authority_and_tls_failure(self):
        for url in ("http://feed.example.org:8080/f", "https://feed.example.org:80/f",
                    "http://user@feed.example.org/f", "http://@feed.example.org/f",
                    "http://feed.example.org:n/f", "http://[invalid/f", "http://converter.example.org/f"):
            with self.subTest(url=url), self.assertRaises(gw.InputError):
                gw.inspect_sources(url)
        self.dns.assert_not_called()
        self.tls.return_value.request.side_effect = ssl.SSLError()
        with self.assertRaisesRegex(gw.InputError, "HTTPS"):
            gw.inspect_sources("http://feed.example.org/f")
        self.assertEqual(self.tls.call_count,1)
        self.plain.assert_not_called()


    def test_nested_and_limits(self):
        with patch.object(gw, "remote", return_value=NODE) as fetch:
            sources = ["HtTp://one.example.org/a","https://two.example.org/a"] * 2
            with self.assertRaisesRegex(gw.InputError, "4 个"):
                gw.inspect_sources("\n".join(sources+["HTTP://five.example.org/a"]))
            fetch.assert_not_called()
            self.assertEqual(gw.inspect_sources("\n".join(sources))[1],4)
            for scheme in ("http","https"):
                nested = scheme + "://inner.example.org/f"
                for body in (nested, base64.b64encode(nested.encode()).decode()):
                    fetch.reset_mock()
                    fetch.return_value = body
                    with self.assertRaisesRegex(gw.InputError,"嵌套"):
                        gw.inspect_sources("http://outer.example.org/f")
                    fetch.assert_called_once()

    def test_redirect_uses_upgraded_base_and_rejects_downgrade(self):
        redirect = MagicMock(status=302)
        redirect.getheader.return_value = "../nodes"
        self.tls.return_value.getresponse.side_effect = [redirect,self.res]
        self.assertEqual(gw.remote("http://feed.example.org:80/v1/feed"),NODE)
        self.assertEqual(self.tls.return_value.request.call_args.args,("GET","/nodes"))
        self.tls.reset_mock()
        redirect.getheader.return_value = "http://elsewhere.example.org/f"
        self.tls.return_value.getresponse.side_effect = [redirect]
        with self.assertRaisesRegex(gw.InputError,"HTTPS"):
            gw.remote("http://feed.example.org/f")
        self.assertEqual(self.tls.call_count,1)
        self.plain.assert_not_called()


class HoppingSourcesTest(unittest.TestCase):
    node = {"type":"hysteria2", "name":"Example", "server":"node.example.org",
            "password":"fixture", "ports":"15000-15100,24443"}

    def check_source(self, **overrides):
        return gw.inspect_sources(yaml.safe_dump({"proxies":[{**self.node, **overrides}]}))

    def test_ports_only_source_and_formats(self):
        parts, count, expected = self.check_source()
        self.assertEqual(count,1)
        normalized = yaml.safe_load(gw.b64(parts[0].partition(",")[2]))["proxies"][0]
        self.assertEqual((normalized["port"],normalized["ports"]),(15000,self.node["ports"]))
        outputs = {
            "clash": yaml.safe_dump({"proxies":[normalized]}).encode(),
            "stash": yaml.safe_dump({"proxies":[{**normalized,"auth":"fixture"}]}).encode(),
            "singbox": b'{"outbounds":[{"type":"hysteria2","server":"node.example.org","server_ports":["15000:15100","24443:24443"],"password":"fixture"}]}',
            "shadowrocket": base64.b64encode(b"hysteria2://fixture@node.example.org:15000-15100,24443/#Example"),
            "surge": b"[Proxy]\nExample = hysteria2, node.example.org, 15000, password=fixture, port-hopping=15000-15100;24443\n"
        }
        for target, output in outputs.items():
            with self.subTest(target=target):self.assertEqual(gw.count_output(target,output),(1,expected))
        _,_,explicit = self.check_source(port=24443)
        self.assertEqual(explicit[0][1],24443)
        _,_,from_uri = gw.inspect_sources("hy2://fixture@[2001:db8::1]:15000/?ports=15001-15100,24443#Example")
        self.assertEqual(from_uri[0][1:],expected[0][1:])

    def test_nonsensical_or_lost_range_rejected(self):
        for ports in ("0-200", "900-100", "65536", "443,,8443", "x"):
            with self.subTest(ports=ports), self.assertRaises(gw.InputError):
                self.check_source(ports=ports)
        with self.assertRaises(gw.InputError): self.check_source(port=70000)
        with self.assertRaises(gw.InputError): self.check_source(type="trojan")
        d=gw.recipe({"target":"clash","list":True,"sources":yaml.safe_dump({"proxies":[self.node]})})
        node={k:v for k,v in self.node.items() if k!="ports"}
        raw=yaml.safe_dump({"proxies":[{**node,"port":15000}]}).encode()
        with patch.object(gw,"request_engine",return_value=raw), self.assertRaisesRegex(gw.InputError,"跳跃端口"):
            gw.build(d)

class StashSourceFidelity(unittest.TestCase):
    def test_explicit_transport_requirements_fail_before_silent_loss(self):
        import yaml
        def sample(name,kind,**extra):
            return dict(name=name,type=kind,server='edge.invalid',port=443,**extra)
        src=yaml.safe_dump({'proxies':[sample('A','vless',udp=False),sample('B','vmess',**{'client-fingerprint':'chrome'}),sample('C','ss')]})
        with self.assertRaisesRegex(gw.InputError,'1 个 VLESS.*1 个 VMess'):
            gw.inspect_sources(src,{},'stash')
        _,written,auth=gw.inspect_sources(src,{'include':'C'},'stash')
        self.assertEqual(written,1)
        self.assertEqual(gw.inspect_sources(src,{},'clash')[1],3)

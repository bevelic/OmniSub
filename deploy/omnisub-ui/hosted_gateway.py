"""Anonymous, same-origin access to a private OmniSub. No recipe database or access logs."""
import base64
import hmac
import csv
import http.client
import ipaddress
import json
import os
import re
import socket
import ssl
import secrets
from contextvars import ContextVar
from time import monotonic
from rename_rules import locked_name, NameRule, NameBatch, RenameError, rename_names
from smart_names import validate_rule, allocate
from source_preview import name_key, rewrite, write_names, unpack, exported_names, Snapshots
from collections import Counter
from pathlib import Path
from urllib.parse import parse_qsl, quote, unquote, urlencode, urljoin, urlsplit

import yaml
from cryptography.fernet import Fernet, InvalidToken
from flask import Flask, Response, jsonify, request, send_from_directory

import rules_center as center
import site_profiles
from stash_input import for_stash_profile

app = Flask(__name__, static_folder=None)
app.register_blueprint(center.bp)
app.config["MAX_CONTENT_LENGTH"] = 96 * 1024
# Lazy initialization keeps health/public catalog usable without reading secrets.
def link_seal():
    return Fernet(Path(os.environ.get("OMNISUB_LINK_KEY_FILE", "/run/secrets/link-key")).read_bytes().strip())
snapshots = Snapshots()
yaml_targets = {"clash", "clashr", "stash"}
ini_sections = {"surge": "Proxy", "surfboard": "Proxy", "loon": "Proxy",
                "quan": "SERVER", "quanx": "server_local", "mellow": "Endpoint"}
uri_targets = {
    "ss": {"ss"}, "ssr": {"ssr"}, "v2ray": {"vmess"}, "v2rayn": {"v2rayn"},
    "v2rayng": {"v2rayn", "v2rayng"}, "trojan": {"trojan"}, "vless": {"vless"},
    "hysteria2": {"hy2", "hysteria2"}, "mixed": None, "shadowrocket": None,
}
targets = yaml_targets | ini_sections.keys() | uri_targets.keys() | {"singbox", "ssd", "sssub"}
surge_versions = ("2", "3", "4", "5", "6")
boolean_options = {"sort", "append_type", "emoji", "add_emoji", "remove_emoji",
                   "tfo", "udp", "scv", "tls13"}
text_options = {"include", "exclude", "filename", "rename", "rename_rule"}
# UI and request validation share this capability map; unsupported controls are hidden.
node_options = {"sort", "append_type", "emoji", "add_emoji", "remove_emoji", "include", "exclude", "filename", "rename", "rename_rule"}
option_targets = {
    **{key: sorted(targets) for key in node_options},
    "udp": ["clash", "clashr", "stash", "surge", "loon", "surfboard", "quanx", "singbox"],
    "tfo": ["clash", "clashr", "surge", "loon", "surfboard", "quanx", "singbox", "mellow"],
    "scv": ["clash", "clashr", "stash", "surge", "loon", "surfboard", "quan", "quanx", "singbox", "v2rayn", "v2rayng", "mellow"],
    "tls13": ["surge", "surfboard", "quanx"],
}
template_targets = sorted(yaml_targets | ini_sections.keys() | {"singbox"})
templates = [
    {"id": "default", "label": "基础代理规则", "targets": template_targets},
    {"id": "direct", "label": "全部直连", "targets": template_targets},
    {"id": "lan", "label": "局域网直连，其余代理", "targets": template_targets},
]
template_paths = {"default": "base/public.ini", "direct": "base/public-direct.ini", "lan": "base/public-lan.ini"}
schemes = {"ss", "ssr", "vmess", "vless", "trojan", "hy2", "hysteria2", "tuic", "hysteria", "anytls"}
LIMIT = 512_000
blocked = set(os.environ.get("DENY_IPS", "").split(","))
assets = Path(__file__).parent / "www"


class InputError(ValueError):
    pass


def check(ok, message):
    if not ok:
        raise InputError(message)


def b64(text):
    return base64.b64decode(text + "=" * (-len(text) % 4), altchars=b"-_", validate=True)


def source_address(url):
    try:
        p = urlsplit(url)
        port = p.port
    except ValueError:
        raise InputError("订阅来源的网址或端口格式无效。") from None
    check(p.hostname and p.username is None and p.password is None and not p.netloc.endswith(":"),
          "请填写不含用户名和密码的完整订阅网址。")
    return p, port


def colocated_feed_ip(p, initial_scheme, hop):
    """One operator-pinned public m-ui vhost, limited to its Clash feed route."""
    host, _, address = os.getenv("OMNISUB_MUI_FEED_ORIGIN", "").partition("=")
    if not host or p.hostname.lower().rstrip(".") != host:
        return None
    check(re.fullmatch(r"(?:[a-z0-9-]+\.)+[a-z][a-z0-9-]*", host)
          and p.netloc.lower() in {host, host + ":443"}
          and hop == 0 and initial_scheme == "https" and not p.fragment
          and re.fullmatch(r"/sub/[A-Za-z0-9_-]{16,128}", p.path)
          and p.query == "format=clash", "请直接使用此订阅站点的 HTTPS Clash 订阅链接。")
    try:
        return ipaddress.ip_address(address)
    except ValueError:
        raise InputError("此订阅站点的部署地址无效。") from None


def remote(url):
    # Promote only the user-supplied URL. Redirects must independently use HTTPS.
    initial, port = source_address(url)
    if initial.scheme == "http":
        check(port in (None, 80), "HTTP 来源仅支持默认端口 80，本站会通过 HTTPS（443）读取。")
        host = initial.netloc if port is None else initial.netloc.rsplit(":", 1)[0]
        url = initial._replace(scheme="https", netloc=host, fragment="").geturl()
    for hop in range(3):
        p, port = source_address(url)
        check(p.scheme == "https" and port in (443, None)
              and p.hostname.lower().rstrip(".") != os.environ["PUBLIC_HOST"].lower().rstrip("."),
              "订阅来源必须是其他站点的公开 HTTPS 地址（443 端口）。")
        feed_ip = colocated_feed_ip(p, initial.scheme, hop)
        addresses = [x[4][0] for x in socket.getaddrinfo(p.hostname, 443, type=socket.SOCK_STREAM)]
        for addr in addresses:
            ip = ipaddress.ip_address(addr)
            check(ip.is_global and not (ip.is_multicast or ip.is_reserved or ip.is_loopback or ip.is_link_local)
                  and not (ip.version == 6 and (ip.ipv4_mapped or ip.sixtofour or ip.teredo
                      or ip in ipaddress.ip_network("64:ff9b::/96"))), "来源不能指向内网或本机。")
            if feed_ip is not None:
                check(ip == feed_ip, "订阅站点地址与部署设置不符。")
            else:
                check(addr not in blocked, "来源不能指向内网或本机。")
        check(addresses, "订阅来源没有公网地址。")
        conn = http.client.HTTPSConnection(p.hostname, timeout=remaining_timeout(6), context=ssl.create_default_context())
        conn._create_connection = lambda _, timeout, source_address=None: socket.create_connection((addresses[0], 443), timeout)
        try:
            conn.request("GET", (p.path or "/") + ("?" + p.query if p.query else ""),
                         headers={"User-Agent":"clash.meta (OmniSub)", "Accept-Encoding":"identity"})
            r = conn.getresponse()
            if r.status in (301, 302, 303, 307, 308):
                check(feed_ip is None, "此订阅站点不接受跳转，请使用原始订阅链接。")
                url = urljoin(url, r.getheader("Location", "")); continue
            check(r.status == 200, "订阅来源未返回可用内容。")
            data = r.read(LIMIT + 1)
            check(0 < len(data) <= LIMIT, "每份来源最多 500 KB。")
            return data.decode("utf-8-sig").strip()
        except ssl.SSLError:
            raise InputError("无法与订阅来源建立受信任的 HTTPS 连接，请确认来源支持 HTTPS 且证书有效。") from None
        except (OSError, http.client.HTTPException):
            raise InputError("未能通过 HTTPS 读取订阅，请确认来源可用后重试。") from None
        finally:
            conn.close()
    raise InputError("订阅来源重定向次数过多。")


def recipe(obj, archived=False):
    check(isinstance(obj, dict) and set(obj) <= {"target", "sources", "list", "ver", "options", "template", "rename_preset"}, "含有不支持的选项。")
    t, src = obj.get("target"), obj.get("sources")
    check(isinstance(t, str) and t in targets and isinstance(src, str) and 0 < len(src.encode()) <= 4200,
          "请选择格式，来源合计最多 4.2 KB。")
    check(type(obj.get("list", False)) is bool and (not obj.get("list") or t in yaml_targets), "仅 YAML 支持节点列表。")
    check("ver" not in obj or (t == "surge" and str(obj["ver"]) in surge_versions), "Surge 支持版本 2 至 6。")
    opts = obj.get("options", {})
    check(isinstance(opts, dict) and set(opts) <= boolean_options | text_options,
          "含有不支持的可选参数。")
    opts = dict(opts)
    if "rename_preset" in obj:
        preset = center.resolve(obj["rename_preset"], "rename", archived)
        check("rename_rule" not in opts or opts["rename_rule"] == preset, "预设已改变，请重新选择。")
        opts["rename_rule"] = preset
    for key, value in opts.items():
        check(t in option_targets[key], "所选客户端不支持该可选参数。")
        if key == "rename_rule":
            try:
                if isinstance(value, dict) and value.get("mode") == "smart": opts[key] = validate_rule(value)
                else: NameRule(value)
            except RenameError as error: raise InputError(str(error))
            continue
        if key in boolean_options:
            check(type(value) is bool, "开关必须为布尔值。")
        else:
            check(isinstance(value, str) and len(value) <= (100 if key == "filename" else 120)
                  and not any(ord(c) < 32 or ord(c) == 127 for c in value),
                  "文本参数过长或含有控制字符。")
            if key == "rename":
                pieces = value.split("@")
                check(len(pieces) == 2 and all(0 < len(piece) <= 40 and piece.strip()
                      and all(c.isalnum() or c in " _-." for c in piece) for piece in pieces),
                      "重命名请使用 原文@新文，两段各最多 40 字，仅支持文字、数字、空格、下划线、短横和点号。")
            if key == "filename":
                check(re.fullmatch(r"[\w .()-]{1,100}", value) is not None
                      and bool(value.strip()) and value.strip() not in {".", ".."}, "文件名含有不支持的字符。")
    check(not ("rename" in opts and "rename_rule" in opts), "请选择一种重命名方式。")
    check(not ("emoji" in opts and ({"add_emoji", "remove_emoji"} & opts.keys())),
          "Emoji 总开关不能与添加、移除选项同时使用。")
    template = obj.get("template", "default")
    check(isinstance(template, str), "分流模板无效。")
    site = template.startswith('site-')
    if not archived and os.getenv("OMNISUB_SITE_CATALOG_ONLY") == "1" and template in ("direct","lan"):
        check(False, "此模板已停止新建。")
    custom = not site and template not in template_paths
    if custom: center.resolve(template, "template", archived)
    profile = center.site_profile(template) if site else None
    supported = ['clash','stash'] if site else ((center.TARGETS if archived else center.custom_targets()) if custom else template_targets)
    if site: supported = [target for target in supported if target in profile['targets']]
    check(template == "default" or (t in supported and not obj.get("list")),
          "所选模板不适用于当前客户端或节点列表。")
    return {"target": t, "sources": src.strip(), "list": obj.get("list", False),
            **({"ver": str(obj.get("ver", "6"))} if t == "surge" else {}),
            **({"options": opts} if opts else {}),
            **({"rename_preset": obj["rename_preset"]} if "rename_preset" in obj else {}),
            **({"template": template} if template != "default" else {})}


def hop_ports(value):
    """Return ordered inclusive intervals without expanding them into individual ports."""
    message = "Hysteria2 端口无效，请使用 1 至 65535 的端口或端口范围。"
    check(type(value) in (str, int) and 0 < len(str(value)) <= 4096, message)
    result = []
    for token in str(value).split(","):
        m = re.fullmatch(r"([0-9]{1,5})(?:[-:]([0-9]{1,5}))?", token.strip())
        check(m, message)
        first, last = int(m[1]), int(m[2] or m[1])
        check(1 <= first <= last <= 65535, message)
        result.append((first, last))
    return result


def hy2_endpoint(host, port, password, ports=None):
    intervals = hop_ports(ports if ports is not None else port)
    if port is None:
        primary = intervals[0][0]
    else:
        check(type(port) in (int, str) and re.fullmatch(r"[0-9]{1,5}", str(port))
              and 1 <= int(port) <= 65535, "Hysteria2 的主端口必须在 1 至 65535 之间。")
        primary = int(port)
    # Different clients serialize the same set as ranges, singletons, or both.
    merged = []
    for first, last in sorted(intervals):
        if merged and first <= merged[-1][1] + 1:
            merged[-1] = (merged[-1][0], max(last, merged[-1][1]))
        else:
            merged.append((first, last))
    return str(host).lower(), primary, password, tuple(merged)


def hy2_uri_endpoint(p):
    authority = p.netloc.rpartition("@")[2]
    if authority.startswith("["):
        authority = authority.partition("]")[2]
    spec = authority.partition(":")[2] or "443"
    extra = dict(parse_qsl(p.query)).get("ports")
    return hy2_endpoint(p.hostname, None, unquote(p.netloc.rpartition("@")[0]),
                        spec + "," + extra if extra else spec)


def inspect_sources(src, options=None, output_target=None, capture=False):
    options = options or {}
    def selected(name):
        name = str(name).casefold()
        return (not options.get("include") or options["include"].casefold() in name) and (not options.get("exclude") or options["exclude"].casefold() not in name)
    parts, count, pins, auth = [], 0, False, []
    volume = 0
    rule = options.get("rename_rule")
    compiled_rule = NameBatch(rule) if rule else None
    def rename(name):
        if not compiled_rule: return name
        after = compiled_rule.add(name)["after"]
        if after != name and output_target in ini_sections and any(c in after for c in ",=[];#"):
            raise InputError("此客户端的节点名称不能包含逗号、等号、方括号或注释分隔符，请调整重命名规则。")
        return after
    def add(text, root=False):
        nonlocal count, pins, volume
        volume += len(text.encode())
        check(volume <= LIMIT * 2, "合并后的订阅过大。")
        lines = [s.strip() for s in text.splitlines() if s.strip() and not s.lstrip().startswith("#")]
        if not lines:
            raise InputError("没有找到节点。")
        if not all("://" in s and re.match(r"^[A-Za-z0-9+.-]+://",s) for s in lines):
            if len(lines)==1 and re.fullmatch(r"[\w+/=_-]+",lines[0],re.ASCII):
                decoded=b64(lines[0]).decode()
                check("://" in decoded or "proxies:" in decoded,"未识别的订阅内容。")
                return add(decoded)
            check(not any(isinstance(t,(yaml.tokens.AnchorToken,yaml.tokens.AliasToken)) for t in yaml.scan(text)), "暂不接受带 YAML 锚点的来源。")
            doc=yaml.safe_load(text)
            check(isinstance(doc,dict) and not doc.get("proxy-providers") and isinstance(doc.get("proxies"),list), "请提供节点链接或带 proxies 的 YAML，嵌套订阅请直接填写原地址。")
            check(all(isinstance(n, dict) and isinstance(n.get("name"), str) for n in doc["proxies"]), "YAML 节点缺少名称。")
            rows=[n for n in doc["proxies"] if selected(n["name"])]
            if not rows: return
            for n in rows:
                if n.get("type") in ("hysteria2","hy2") and n.get("ports") is not None:
                    ranges = hop_ports(n["ports"])
                    port = n.get("port")
                    if port is None or type(port) is int and port == 0 or port == "0":
                        n["port"] = ranges[0][0]
                    n["ports"] = ",".join(str(a) if a == b else f"{a}-{b}" for a,b in ranges)
                if capture: continue
                check(isinstance(n,dict) and isinstance(n.get("name"),str) and n.get("server") and n.get("port"),"YAML 节点缺少名称、地址或端口。")
                pins |= any(str(k).lower() in ("fingerprint","server-cert-fingerprint","pinsha256","certificate-public-key-sha256") and n[k] for k in n)
                if n.get("type") in ("hysteria2","hy2"):
                    pw=n.get("auth",n.get("password"))
                    check(isinstance(pw,str) and pw and pw==n.get("password",pw),"Hysteria2 的认证字段为空或不一致。")
                    n.update(auth=pw,password=pw)
                    auth.append(hy2_endpoint(n["server"],n["port"],pw,n.get("ports")))
            if compiled_rule:
                for node in rows: node["name"] = rename(node["name"])
            count+=len(rows)
            parts.append("data:text/plain;base64,"+base64.b64encode(yaml.safe_dump({"proxies":rows},allow_unicode=True).encode()).decode())
            return
        for line in lines:
            check("|" not in line.partition("#")[0], "每个来源请单独写一行。")
            if line.lower().startswith(("http://", "https://")):
                check(root, "订阅内容中包含嵌套网址，请直接填写原订阅地址。")
                add(remote(line)); continue
            p=urlsplit(line)
            if "|" in p.fragment:
                line = line.partition("#")[0] + "#" + quote(unquote(p.fragment), safe="")
            check(p.scheme in schemes and len(line)<=16384,"存在不支持的来源或嵌套网址。")
            name = unquote(p.fragment)
            can_rename = bool(name)
            if p.scheme == "vmess":
                can_rename = False
                try:
                    doc = json.loads(b64(p.netloc + p.path))
                    if isinstance(doc, dict) and isinstance(doc.get("ps"), str):
                        name = doc["ps"]
                        can_rename = bool(name)
                except (ValueError, UnicodeError): pass
            if p.scheme == "ssr":
                can_rename = False
                try:
                    decoded = b64(p.netloc + p.path).decode()
                    query = decoded.partition("/?")[2]
                    remarks = dict(parse_qsl(query)).get("remarks")
                    if remarks:
                        name = b64(remarks).decode()
                        can_rename = bool(name)
                except (ValueError, UnicodeError): pass
            if not selected(name): continue
            changed = rename(name) if compiled_rule and can_rename else name
            if changed != name:
                if p.scheme == "vmess":
                    doc = json.loads(b64(p.netloc+p.path))
                    doc["ps"] = changed
                    line = "vmess://"+base64.b64encode(json.dumps(doc,ensure_ascii=False,separators=(",",":")).encode()).decode()
                elif p.scheme == "ssr":
                    decoded = b64(p.netloc+p.path).decode()
                    server, sep, query = decoded.partition("/?")
                    fields = parse_qsl(query, keep_blank_values=True)
                    encoded_name = base64.urlsafe_b64encode(changed.encode()).decode().rstrip("=")
                    fields = [(key,value) for key,value in fields if key!="remarks"]+[("remarks",encoded_name)]
                    line = "ssr://"+base64.urlsafe_b64encode((server+"/?"+urlencode(fields)).encode()).decode().rstrip("=")
                else:
                    line = line.partition("#")[0]+"#"+quote(changed,safe="")

            pins |= any(k.lower() in ("pinsha256","fingerprint","server-cert-fingerprint") for k,_ in parse_qsl(p.query))
            if not capture and p.scheme in ("hy2","hysteria2"):
                secret=unquote(p.netloc.rpartition("@")[0])
                check(secret and p.hostname,"Hysteria2 节点缺少认证或服务器地址。")
                # Current release can leave percent escapes in exported credentials.
                check("%" not in p.netloc.rpartition("@")[0], "此版本不能可靠转换含转义口令的 Hysteria2 链接，请改用节点 YAML。")
                auth.append(hy2_uri_endpoint(p))
            count+=1;parts.append(line)
    check(sum(s.strip().lower().startswith(("http://", "https://")) for s in src.splitlines())<=4,"一次最多合并 4 个订阅。")
    add(src,True)
    check(0<count<=512,"一次可转换 1 至 512 个节点。")
    check(capture or not pins,"此版本尚不能在所有格式保留证书指纹，已停止转换。请在对应客户端使用原配置。")
    return parts,count,auth


_conversion_deadline = ContextVar("conversion_deadline", default=None)


def remaining_timeout(limit):
    deadline = _conversion_deadline.get()
    if deadline is None: return limit
    left = deadline - monotonic()
    check(left > 0, "转换超时，请稍后重试。")
    return min(limit, left)


def request_engine(params):
    path="/sub?"+urlencode(params)
    check(len(path)<750_000,"合并后的节点过大。")
    c=http.client.HTTPConnection("engine",25500,timeout=remaining_timeout(16))
    try:
        c.request("GET",path); r=c.getresponse()
        check(r.status==200,"OmniSub 无法生成所选格式，请检查来源和客户端。")
        raw=r.read(3_000_001)
    finally:c.close()
    check(0<len(raw)<=3_000_000,"转换结果为空或过大。")
    return raw


def inline_clash_subscriptions(raw, params, parts):
    """Materialize the synthetic data providers for the existing public template."""
    result = yaml.safe_load(raw)
    providers = result.get("proxy-providers")
    if not providers:
        return raw

    message = "站点模板无法安全展开这组 Mihomo 节点，已停止生成。"
    data_sources = {part for part in parts if part.startswith("data:text/plain;base64,")}
    check(isinstance(providers, dict) and all(
        isinstance(entry, dict) and entry.get("type") == "http" and entry.get("url") in data_sources
        for entry in providers.values()
    ), message)

    # public.ini has one select group matching every supplied node, then DIRECT.
    # If the template changes, don't silently rewrite any more complex groups.
    groups = result.get("proxy-groups")
    check(isinstance(groups, list) and len(groups) == 1 and isinstance(groups[0], dict), message)
    group = groups[0]
    direct_names = [node["name"] for node in result.get("proxies", [])]
    check(group.get("type") == "select" and group.get("filter") == ".*"
          and set(group.get("use") or []) == set(providers)
          and group.get("proxies") == direct_names + ["DIRECT"], message)

    inline = yaml.safe_load(request_engine({**params, "list": "true"}))
    rows = inline.get("proxies")
    check(isinstance(rows, list) and all(
        isinstance(node, dict) and isinstance(node.get("name"), str) for node in rows
    ), message)
    names = [node["name"] for node in rows]
    check(len(set(names)) == len(names) and group.get("name") not in names
          and "DIRECT" not in names, message)
    group["proxies"] = names + ["DIRECT"]
    del group["use"], group["filter"], result["proxy-providers"]
    result["proxies"] = rows
    out = yaml.safe_dump(result, allow_unicode=True, sort_keys=False).encode()
    check(len(out) <= 3_000_000, "转换结果过大。")
    return out


def count_output(t, raw, protocols=None):
    """Count real nodes and extract the Hysteria2 credentials that must survive conversion."""
    auth = []
    def counted(kinds):
        if protocols is not None:
            aliases = {"shadowsocks":"ss", "shadowsocksr":"ssr", "hy2":"hysteria2", "vmess1":"vmess"}
            allowed = schemes | {"socks", "socks5", "https", "http", "snell", "wireguard"}
            for kind in kinds:
                key = str(kind).lower()
                key = aliases.get(key, key)
                if key in allowed: protocols[key] += 1
    if t in yaml_targets:
        document = yaml.safe_load(raw)
        check(isinstance(document, dict) and "proxies" in document, "转换结果缺少节点列表。")
        rows = document["proxies"]
        if rows is None: rows = []  # Some engine builds serialize an empty sequence as null.
        check(isinstance(rows,list) and all(isinstance(n,dict) for n in rows), "转换结果的节点列表无效。")
        field = "auth" if t == "stash" else "password"
        auth = [hy2_endpoint(n.get("server"), n["port"], n.get(field), n.get("ports"))
                for n in rows if n.get("type") == "hysteria2"]
        counted(n.get("type") for n in rows)
        return len(rows), auth
    if t in ini_sections:
        section = re.escape(ini_sections[t])
        block = re.search(rf"^\[{section}\][ \t]*\r?\n(.*?)(?=^\[|\Z)", raw.decode(), re.I | re.M | re.S)
        check(block, "OmniSub 没有生成所选客户端的代理配置。")
        lines = [line.strip() for line in block[1].splitlines()
                 if line.strip() and not line.lstrip().startswith(("#", ";"))]
        if t == "mellow":
            rows = [next(csv.reader([line], skipinitialspace=True)) for line in lines]
            rows = [r for r in rows if len(r)>2 and r[1].strip().lower() != "builtin"]
            counted(r[1].strip() for r in rows)
            return len(rows), auth
        if t == "quanx":
            # Each entry starts with the protocol to the left of "="; the
            # first CSV value is the server address, not a protocol name.
            kinds = [m[1] for line in lines if (m := re.match(r"^([a-z0-9-]+)\s*=\s*[^,]+,", line, re.I))]
            counted(kinds)
            return len(kinds), auth
        rows = []
        for line in lines:
            _, sep, value = line.partition("=")
            if sep:
                fields = next(csv.reader([value.strip()], skipinitialspace=True))
                if (len(fields) >= 2 and re.fullmatch(r"[\w-]+", fields[0], re.ASCII)
                        and fields[0].lower() not in {"direct", "reject", "reject-tinygif"}):
                    rows.append(fields)
        if t in {"surge", "loon"}:
            for row in rows:
                if len(row) >= 4 and row[0].lower() in {"hysteria2", "hy2"}:
                    if t == "surge":
                        opts = dict(v.strip().split("=", 1) for v in row[3:] if "=" in v)
                        password = opts.get("password")
                        ports = opts["port-hopping"].replace(";",",") if "port-hopping" in opts else None
                    else:
                        password = row[3]
                        ports = None
                    auth.append(hy2_endpoint(row[1].strip(), row[2], password, ports))
        # Until credentials in other INI dialects can be verified, the shared
        # equivalence check rejects Hysteria2 input rather than risking data loss.
        counted(r[0] for r in rows)
        return len(rows), auth
    if t == "singbox":
        doc = json.loads(raw)
        rows = [r for r in doc.get("outbounds", []) if r.get("server")
                and r.get("type") not in {"direct", "block", "dns", "selector", "urltest"}]
        endpoints = [r for r in doc.get("endpoints", []) if r.get("type") == "wireguard"]
        auth = [hy2_endpoint(r["server"], r.get("server_port"), r.get("password"),
                             ",".join(r["server_ports"]) if "server_ports" in r else None)
                for r in rows if r.get("type") == "hysteria2"]
        counted(r.get("type") for r in (*rows, *endpoints))
        return len(rows) + len(endpoints), auth
    if t in {"ssd", "sssub"}:
        if t == "ssd":
            check(raw.startswith(b"ssd://"), "OmniSub 没有生成 SSD 订阅。")
            doc = json.loads(b64(raw[6:].decode().strip()))
        else:
            doc = json.loads(raw)
        rows = doc if t == "sssub" and isinstance(doc, list) else doc["servers"]
        check(isinstance(rows, list) and all(isinstance(r, dict) and r.get("server") for r in rows),
              "OmniSub 没有生成有效的 Shadowsocks 订阅。")
        counted("ss" for r in rows)
        return len(rows), auth
    links = [urlsplit(line) for line in b64(raw.decode().strip()).decode().splitlines() if line.strip()]
    expected = uri_targets[t]
    check(all(link.scheme and (link.netloc or link.path) and (expected is None or link.scheme in expected)
              for link in links), "OmniSub 返回了所选格式不支持的节点链接。")
    for p in links:
        if p.scheme in {"hysteria2", "hy2"}:
            auth.append(hy2_uri_endpoint(p))
        elif t in {"v2rayn", "v2rayng"} and p.netloc == "hysteria2":
            row = json.loads(b64(p.path.removeprefix("/")))
            auth.append(hy2_endpoint(row["Address"], row["Port"], row.get("Password"), row.get("Ports") or None))
    counted(p.netloc if p.scheme in {"v2rayn","v2rayng"} else p.scheme for p in links)
    return len(links), auth


def materialize(d):
    # Fetch once with the existing SSRF/size protections, before option filtering.
    return inspect_sources(d["sources"], capture=True)[0]


def prepare_parts(d, originals):
    options = dict(d.get("options", {}))
    rule = options.get("rename_rule")
    smart = isinstance(rule, dict) and rule.get("mode") == "smart"
    if smart: options.pop("rename_rule")
    parts, total, auth = [], 0, []
    for original in originals:
        source = b64(original.partition(",")[2]).decode() if original.startswith("data:") else original
        # Empty filtered subparts are allowed; the complete set must remain nonempty.
        try: subparts, count, credentials = inspect_sources(source, options, d["target"])
        except InputError as error:
            if str(error) == "一次可转换 1 至 512 个节点。": continue
            raise
        parts.extend(subparts); total += count; auth.extend(credentials)
    check(0 < total <= 512, "一次可转换 1 至 512 个节点。")
    rows = None
    if smart: parts, rows = rewrite(parts, rule, name_key(), d["target"])
    if rows is None:
        before, _ = unpack(originals); after, _ = unpack(parts)
        def selected_record(r):
            name = r["name"].casefold()
            return (not options.get("include") or options["include"].casefold() in name) and (not options.get("exclude") or options["exclude"].casefold() not in name)
        before = [r for r in before if selected_record(r)]
        rows = [{"before": a["name"], "after": b["name"], "changed": a["name"] != b["name"], "warnings": []} for a, b in zip(before, after)]
        if options.get("rename"):
            old, new = options["rename"].split("@")
            for row in rows:
                if not locked_name(row["before"]): row["after"] = row["after"].replace(old, new)
            if any(locked_name(r["before"]) for r in rows):
                _, writers = unpack(parts)
                parts = write_names(parts, writers, [{**r, "changed": r["before"] != r["after"]} for r in rows], d["target"])
        if rule: rename_names(rule, [r["name"] for r in before])
    if any(locked_name(r["before"]) for r in rows):
        parts = rewrite_dialers(parts, {r["before"]:r["after"] for r in rows})
    return parts, total, auth, rows



def rewrite_dialers(parts, mapping):
    """YAML node references must follow names through both rename and shielding."""
    out = list(parts)
    for i, part in enumerate(parts):
        if not part.startswith('data:'): continue
        doc = yaml.safe_load(b64(part.partition(',')[2]))
        changed = False
        for node in doc['proxies']:
            ref = node.get('dialer-proxy')
            if ref in mapping and mapping[ref] != ref:
                node['dialer-proxy'] = mapping[ref]
                changed = True
        if changed:
            out[i] = 'data:text/plain;base64,' + base64.b64encode(yaml.safe_dump(doc,allow_unicode=True).encode()).decode()
    return out


def incompatible_locked_name(name, target):
    return target in ini_sections and locked_name(name) and any(c in name for c in ',=[];#')


def protect_locked(parts, target):
    """Keep protected names out of engine display transforms; filters ran earlier."""
    records, writers = unpack(parts)
    names = [r['name'] for r in records if locked_name(r['name'])]
    check(len(names) == len(set(names)), "受保护节点名称重复，请先修改来源名称。")
    check(not any(incompatible_locked_name(n, target) for n in names),
          "目标格式不能完整保留受保护节点名称中的分隔符。")
    prefix = 'OmniSubLocked' + secrets.token_hex(16)
    mapping = {}
    rows = []
    for i, record in enumerate(records):
        name = record['name']
        if locked_name(name):
            check(record.get('writable', True), "来源没有可写名称，无法保护节点名称。")
            token = prefix + ('%04d' % i)
            mapping[token] = name
            rows.append(dict(after=token, changed=True))
        else:
            rows.append(dict(after=name, changed=False))
    return (rewrite_dialers(write_names(parts, writers, rows, target), {name:token for token,name in mapping.items()}), mapping) if mapping else (parts, {})


def restore_locked(target, raw, mapping):
    if not mapping: return raw
    def label(value):
        if not isinstance(value, str): return value
        hits = [token for token in mapping if token in value]
        if not hits: return value
        check(len(hits) == 1, "无法唯一还原受保护节点名称。")
        token = hits[0]
        # Only the engine's documented display prefixes may surround our token.
        bare = _FLAG_PREFIX.sub('', _TYPE_PREFIX.sub('', value, count=1))
        check(bare == token, "转换器改写了受保护节点名称，已停止生成。")
        return mapping[token]
    def visit(value):
        if isinstance(value, dict): return {k:visit(v) for k,v in value.items()}
        if isinstance(value, list): return [visit(v) for v in value]
        return label(value)
    if target in yaml_targets:
        return yaml.safe_dump(visit(yaml.safe_load(raw)), allow_unicode=True, sort_keys=False).encode()
    if target == 'singbox':
        return json.dumps(visit(json.loads(raw)), ensure_ascii=False).encode()
    if target in {'ssd', 'sssub'}:
        doc = json.loads(b64(raw[6:].decode())) if target == 'ssd' else json.loads(raw)
        result = json.dumps(visit(doc), ensure_ascii=False).encode()
        return b'ssd://' + base64.b64encode(result) if target == 'ssd' else result
    if target in ini_sections:
        text = raw.decode()
        # INI references and names are unquoted because unsafe names were rejected.
        pattern = r'(?:\[(?:SS|SSR|VMess|Trojan|Snell|HTTP|HTTPS|SOCKS5|WireGuard|Vless|Hysteria2?|Tuic|AnyTLS|Naive|Mieru|Unknown)\] )?(?:[\U0001F1E6-\U0001F1FF]{2}\s*)?'
        for token, name in mapping.items():
            text = re.sub(pattern + re.escape(token) + r'(?![A-Za-z0-9])', lambda _:name, text, flags=re.I)
        return text.encode()
    links = b64(raw.decode().strip()).decode().splitlines()
    records, writers = unpack(links)
    rows = [dict(after=label(r['name']), changed=label(r['name']) != r['name']) for r in records]
    return base64.b64encode('\n'.join(write_names(links, writers, rows, target)).encode())

def sort_restored(target, raw, names, locked, opts):
    """Mirror the engine's stable Remark sort, which precedes type decoration."""
    def key(name):
        return _TYPE_PREFIX.sub('', name, count=1) if opts.get('append_type') and name not in locked else name
    known = set(names)
    def refs(values):
        # Keep builtin/group slots in place; sort only actual node references.
        ordered = iter(sorted((n for n in values if n in known), key=key))
        return [next(ordered) if n in known else n for n in values]
    def nodes(values, field):
        ordered = iter(sorted((n for n in values if n.get(field) in known), key=lambda n:key(n[field])))
        return [next(ordered) if n.get(field) in known else n for n in values]
    if target in yaml_targets:
        doc = yaml.safe_load(raw)
        doc['proxies'] = nodes(doc.get('proxies',[]), 'name')
        for group in doc.get('proxy-groups',[]):
            if isinstance(group.get('proxies'),list):group['proxies'] = refs(group['proxies'])
        return yaml.safe_dump(doc,allow_unicode=True,sort_keys=False).encode()
    if target == 'singbox':
        doc = json.loads(raw)
        for field in ('outbounds','endpoints'):
            if field in doc:doc[field] = nodes(doc[field], 'tag')
        for row in doc.get('outbounds',[]):
            if isinstance(row.get('outbounds'),list):row['outbounds'] = refs(row['outbounds'])
        return json.dumps(doc,ensure_ascii=False).encode()
    if target in {'ssd','sssub'}:
        doc = json.loads(b64(raw[6:].decode())) if target == 'ssd' else json.loads(raw)
        values = doc if isinstance(doc,list) else doc['servers']
        ordered = sorted(values,key=lambda n:key(n.get('remarks',n.get('name',''))))
        if isinstance(doc,list):doc = ordered
        else:doc['servers'] = ordered
        result = json.dumps(doc,ensure_ascii=False).encode()
        return b'ssd://' + base64.b64encode(result) if target == 'ssd' else result
    if target in ini_sections:
        text = raw.decode()
        section = re.search(r'^\['+re.escape(ini_sections[target])+r'\]\s*\n(.*?)(?=^\[|\Z)',text,re.M|re.I|re.S)
        check(section is not None, '无法核对受保护节点的排序。')
        lines = section[1].splitlines(keepends=True)
        def line_name(line):
            if target == 'quanx':
                match = re.search(r'(?:^|,)\s*tag\s*=\s*(.*?)(?:,|$)',line)
                return match[1].strip() if match else ''
            if target == 'mellow':return line.partition(',')[0].strip()
            return line.partition('=')[0].strip()
        ordered = iter(sorted((line for line in lines if line_name(line) in known), key=lambda line:key(line_name(line))))
        result = ''.join(next(ordered).rstrip('\r\n')+'\n' if line_name(line) in known else line for line in lines)
        text = text[:section.start(1)] + result + text[section.end(1):]
        # INI names with commas were rejected before conversion, so splitting
        # reference fields cannot split a protected name.
        def sort_group(match):
            fields = match[2].split(',')
            values = [field.strip() for field in fields]
            reordered = values[:1] + refs(values[1:])
            return match[1] + ', '.join(reordered)
        groups = re.search(r'^\[Proxy Group\]\s*\n(.*?)(?=^\[|\Z)',text,re.M|re.I|re.S)
        if groups:
            content = re.sub(r'^(\s*[^=\n]+\s*=\s*)([^\n]+)',sort_group,groups[1],flags=re.M)
            text = text[:groups.start(1)] + content + text[groups.end(1):]
        return text.encode()
    links = b64(raw.decode().strip()).decode().splitlines()
    records,_ = unpack(links)
    ordered = sorted(zip(records,links), key=lambda item:key(item[0]['name']))
    return base64.b64encode('\n'.join(line for _,line in ordered).encode())


_TYPE_PREFIX = re.compile(r"^\[(?:SS|SSR|VMess|Trojan|Snell|HTTP|HTTPS|SOCKS5|WireGuard|Vless|Hysteria2?|Tuic|AnyTLS|Naive|Mieru|Unknown)\] ", re.I)
_FLAG_PREFIX = re.compile(r"^(?:[\U0001F1E6-\U0001F1FF]{2}\s*)+")

def match_display(rows, exported, opts):
    """Match exact labels first, then only transformations explicitly requested."""
    flag = any(opts.get(k) for k in ("emoji", "add_emoji", "remove_emoji"))
    def bare(n, target=False):
        if target and opts.get("append_type"): n = _TYPE_PREFIX.sub("", n, count=1)
        return _FLAG_PREFIX.sub("", n) if flag else n
    waiting = []
    available = set(exported)
    for row in rows:
        if row["after"] in available: available.remove(row["after"])
        else: waiting.append(row)
    by_name = {}
    for n in available: by_name.setdefault(bare(n, True), []).append(n)
    needed = Counter(bare(r["after"]) for r in waiting)
    for row in waiting:
        key = bare(row["after"])
        candidates = by_name.get(key, [])
        check(len(candidates) == needed[key] == 1, "显示选项导致名称无法唯一对应，请调整 Emoji 或类型设置。")
        row["after"] = candidates[0]


def _subset(parts, writers, keep):
    """Keep source order and exact surviving options, including duplicate names."""
    if len(keep) == len(writers):
        return parts
    by_part = {}
    for pos, (kind, i, obj, _) in enumerate(writers):
        if pos in keep:
            by_part.setdefault(i, []).append(obj if kind == "yaml" else None)
    out = []
    for i, part in enumerate(parts):
        if i not in by_part: continue
        if part.startswith("data:"):
            doc = yaml.safe_dump({"proxies": by_part[i]}, allow_unicode=True, sort_keys=False)
            out.append("data:text/plain;base64," + base64.b64encode(doc.encode()).decode())
        else:
            out.append(part)
    return out


def _flag_off(value):
    return value is False or isinstance(value, str) and value.casefold().strip() in {"false", "0"}


def _stash_reason(kind, fields):
    if kind == "vless" and _flag_off(fields.get("udp")):
        return "VLESS：无法确认 Stash 会对该节点禁用 UDP"
    if kind == "vmess" and any(fields.get(k) for k in ("client-fingerprint", "fp")):
        return "VMess：Stash 无法保留指定的 TLS 客户端指纹"
    return None


def _candidates(d, parts, skips):
    records, writers = unpack(parts)
    opts = d.get("options", {})
    allowed = {"ss":{"ss","ssr"}, "ssr":{"ss","ssr"}, "ssd":{"ss","ssr"}, "sssub":{"ss","ssr"}, "vless":{"vless"},
               "v2ray":{"vmess"}, "trojan":{"trojan"}, "hysteria2":{"hy2","hysteria2"}}
    pin_keys = {"fingerprint","server-cert-fingerprint","pinsha256","certificate-public-key-sha256"}
    keep = set()
    for i, (record, (kind, part, obj, _)) in enumerate(zip(records, writers)):
        name = record["name"].casefold()
        if (opts.get("include") and opts["include"].casefold() not in name or
                opts.get("exclude") and opts["exclude"].casefold() in name):
            continue
        if kind == "yaml":
            fields = obj
            kind = str(fields.get("type", "")).casefold()
        else:
            fields = dict(parse_qsl(urlsplit(parts[part]).query))
            if kind == "vmess" and isinstance(obj, dict): fields.update(obj)
        pins_in_source = any(str(k).casefold() in pin_keys and v for k,v in fields.items())
        reason = _stash_reason(kind, fields) if d["target"] == "stash" else None
        if d["target"] in allowed and kind not in allowed[d["target"]]:
            reason = "目标格式不支持此节点协议"
        if pins_in_source: reason = "目标格式无法安全保留该节点的证书指纹"
        if incompatible_locked_name(record["name"], d["target"]):
            reason = "目标格式不能完整保留带锁节点名中的分隔符"
        if reason: skips[reason] += 1
        else: keep.add(i)
    check(keep or not skips, "没有可供当前客户端使用的节点。请更换客户端或订阅来源。")
    check(keep, "筛选后没有节点。")
    return _subset(parts, writers, keep)


def stash_nodes_only(raw):
    # The Stash engine emits default policy groups even when list=true.
    # The carrier profile supplies its own policies after node conversion.
    doc = yaml.safe_load(raw)
    check(isinstance(doc, dict) and "proxies" in doc and isinstance(doc["proxies"], (list, type(None))),
          "转换结果缺少节点列表。")
    return yaml.safe_dump({"proxies": doc["proxies"] or []}, allow_unicode=True, sort_keys=False).encode()


class _PartialExport(Exception):
    pass


def build(d, originals=None, preview=False, skips=None, protocols=None):
    token = _conversion_deadline.set(monotonic() + 25)
    try:
        return _convert(d, originals, preview, Counter() if skips is None else skips, protocols)
    finally:
        _conversion_deadline.reset(token)


def _convert(d, originals, preview, skips, protocols=None):
    originals = materialize(d) if originals is None else originals
    selected = _candidates(d, originals, skips)
    try:
        return _build(d, selected, preview, protocols)
    except _PartialExport as error:
        params, parts, total, written = error.args
    # Identify a partial engine export with disposable ASCII names. Never try to
    # infer lost identities from sorted, duplicated, or transformed display names.
    records, writers = unpack(parts)
    check(len(records) == total and 0 <= written < total, "无法核对导出的节点数量。")
    check(written > 0, "没有可供当前客户端使用的节点。请更换客户端或订阅来源。")
    labels = ["OmniSubProbe%04d" % i for i in range(total)]
    check(all(kind not in ("ssr", "vmess", "v2rayn", "v2rayng") or obj is not None
              for kind, _, obj, _ in writers), "无法识别部分节点的名称，已停止生成。")
    marked = write_names(parts, writers, [{"after": n, "changed": True} for n in labels], d["target"])
    if d["target"] == "stash": marked = for_stash_profile(marked)
    probe = {k:v for k,v in params.items() if k not in ("rename","append_type","emoji","sort")}
    probe.update(url="|".join(marked), add_emoji="false", remove_emoji="false")
    if d["target"] in yaml_targets: probe["list"] = "true"
    probe_raw = request_engine(probe)
    if d["target"] == "stash": probe_raw = stash_nodes_only(probe_raw)
    names = exported_names(d["target"], probe_raw, ini_sections)
    observed = set(names)
    check(len(observed) == len(names) == written and observed.issubset(labels),
          "无法唯一核对客户端保留的节点，已停止生成。")
    _, original_writers = unpack(selected)
    check(len(original_writers) == total, "无法核对筛选后的来源。")
    kept = _subset(selected, original_writers, {i for i,n in enumerate(labels) if n in observed})
    skips["目标客户端无法导出该节点的协议或参数"] += total - written
    try: return _build(d, kept, preview, protocols)
    except _PartialExport: raise InputError("两次转换结果不一致，已停止生成。") from None


def _build(d, originals, preview=False, protocols=None):
    smart = d.get("options", {}).get("rename_rule", {}).get("mode") == "smart"
    profile = center.site_profile(d['template']) if d.get('template','').startswith('site-') else None
    name_options = {'rename_rule','rename','emoji','add_emoji','remove_emoji','append_type'}
    public_routes = bool(profile and site_profiles.has_site_routes(profile))
    preserve_membership = public_routes or bool(profile and profile.get('format',1) == 2 and name_options.intersection(d.get('options',{})))
    parts, total, auth, preview_rows = prepare_parts(d, originals)
    t = d["target"]
    parts, locked = protect_locked(parts, t)
    site_output = d.get("template","").startswith("site-")
    # Preserve source identity and rename previews; adapt only the final Stash export.
    export_parts = for_stash_profile(parts) if t == "stash" else parts
    params = {"target": t, "url": "|".join(export_parts), "config": template_paths.get(d.get("template", "default"), template_paths["default"]),
              "expand": "true", "insert": "false", "upload": "false",
              **{k: str(v).lower() for k, v in d.get("options", {}).items() if k in boolean_options}}
    if d.get("options", {}).get("emoji") is False:
        params.pop("emoji", None)
        params.update(add_emoji="false", remove_emoji="false")
    if t == "singbox" and d.get("template") == "lan":
        params["config"] = "base/public-lan-singbox.ini"
    if d.get("options", {}).get("rename") and not locked:
        old, new = d["options"]["rename"].split("@")
        params["rename"] = re.escape(old) + "@" + new
    if d["list"] or site_output:
        params["list"] = "true"
    if t == "surge":
        params["ver"] = d["ver"]
    raw = request_engine(params)
    if t in {"clash", "clashr"} and "list" not in params and any(part.startswith("data:") for part in parts):
        raw = inline_clash_subscriptions(raw, params, parts)
    # The engine has different option overlay paths for URI and synthetic YAML inputs.
    # Materialized Mihomo nodes are local output, so apply only explicitly requested
    # UDP/TFO fields after provider expansion and preserve all defaults otherwise.
    requested = {key: d.get("options", {})[key] for key in ("udp", "tfo")
                 if key in d.get("options", {})}
    if t in {"clash", "clashr"} and requested:
        document = yaml.safe_load(raw)
        check(isinstance(document, dict) and isinstance(document.get("proxies"), list),
              "无法为当前 Mihomo 输出应用 UDP/TFO 设置。")
        check(not document.get("proxy-providers"),
              "UDP/TFO 需要内联节点，当前来源无法安全展开。")
        for node in document["proxies"]:
            check(isinstance(node, dict), "Mihomo 节点格式无效。")
            tcp_types = {"ss", "ssr", "vmess", "vless", "trojan", "http", "socks5"}
            datagram_types = {"hysteria", "hysteria2", "tuic"}
            for key, value in requested.items():
                if node.get(key) is value:
                    continue
                if node.get("type") in tcp_types:
                    node[key] = value
                elif node.get("type") in datagram_types and ((key == "udp" and value) or (key == "tfo" and not value)):
                    # Datagram transports already require UDP and cannot use TCP Fast Open.
                    continue
                else:
                    raise InputError("当前节点协议无法表达所选 UDP/TFO 设置，请恢复后端默认或更换节点。")
        raw = yaml.safe_dump(document, allow_unicode=True, sort_keys=False).encode()
        check(len(raw) <= 3_000_000, "转换结果过大。")
    if t == "surge":
        raw = b"\n".join(line for line in raw.split(b"\n") if not line.startswith(b"#!MANAGED-CONFIG"))
    if t == "stash" and params.get("list") == "true":
        raw = stash_nodes_only(raw)
    raw = restore_locked(t, raw, locked)
    deferred_profile = center.site_profile(d["template"]) if site_output else None
    if site_output and deferred_profile.get("format",1) != 2 and not public_routes:
        try:
            raw = site_profiles.render(center.site_profile(d["template"]),raw)
        except ValueError as e:
            raise InputError(str(e)) from e
    elif not site_output and d.get("template","default") not in template_paths:
        raw = center.rule_output(t, raw, center.resolve(d["template"], "template", True))
    trial_protocols = Counter() if protocols is not None else None
    written, actual_auth = count_output(t, raw, trial_protocols)
    if written < total: raise _PartialExport(params, parts, total, written)
    check(Counter(row[:3] for row in actual_auth) == Counter(row[:3] for row in auth), "转换后的 Hysteria2 认证与来源不一致，已停止交付。")
    check(Counter(actual_auth) == Counter(auth), "所选格式未完整保留 Hysteria2 跳跃端口，请更换目标格式。")
    check(written == total, "所选格式不能完整保留这组节点，已停止生成。请按协议拆分或更换格式。")
    if smart or preview or preserve_membership or locked:
        final_names = exported_names(t, raw, ini_sections)
        check(len(final_names) == total, "无法逐项核对目标导出的节点名称，已停止生成。")
        check(all(isinstance(n, str) and n.strip() for n in final_names), "目标格式没有可展示的节点名称，无法完整预览。")
        check(len(set(final_names)) == len(final_names), "目标导出存在重复名称，已停止生成。")
        if locked:
            final_counts = Counter(final_names)
            check(all(final_counts[name] == 1 for name in locked.values()),
                  "转换器未完整保留受保护节点名称，已停止生成。")
        # Match by name when unchanged; engine sort/emoji/type overlays may reorder.
        check(isinstance(preview_rows,list) and len(preview_rows)==total, "无法完整核对改名前名称，已停止生成以保留模板分组。")
        generated = [r["after"] for r in preview_rows]
        expected = Counter(generated)
        # A format exporter must not silently alter generated names. Explicit display
        # overlays are handled below only when a reversible mapping is established.
        opts = d.get("options", {})
        overlays = opts.get("append_type") or opts.get("emoji") or opts.get("add_emoji") or opts.get("remove_emoji")
        if Counter(final_names) != expected:
            check(overlays, "目标导出改写了节点名称，无法核对一一对应关系，请更换目标或名称。")
            match_display(preview_rows, final_names, opts)
        for row in preview_rows: row["changed"] = row["before"] != row["after"]
    if locked and d.get("options", {}).get("sort"):
        raw = sort_restored(t, raw, final_names, set(locked.values()), d.get("options", {}))
    if site_output and (deferred_profile.get("format",1) == 2 or public_routes):
        try:
            if preserve_membership:
                aliases = {row['after']:row['before'] for row in preview_rows}
                check(len(aliases)==total, "无法唯一核对改名前名称，已停止生成以保留模板分组。")
                raw = site_profiles.render(deferred_profile,raw,original_names=aliases,**({"client":t, **({"unlock_routes":True} if d.get("private_routes") else {})} if public_routes else {}))
            else:
                raw = site_profiles.render(deferred_profile,raw,**({"client":t, **({"unlock_routes":True} if d.get("private_routes") else {})} if public_routes else {}))
        except ValueError as e:
            raise InputError(str(e)) from e
    if protocols is not None: protocols.update(trial_protocols)
    if preview: return raw, written, preview_rows
    return raw, written


@app.errorhandler(Exception)
def failed(e):
    from werkzeug.exceptions import HTTPException
    if isinstance(e,HTTPException):return jsonify(error=e.name),e.code
    if isinstance(e,RenameError) and str(e)=="预览已过期，请重新预览。":return jsonify(error=str(e),code="snapshot_expired"),422
    return jsonify(error=str(e) if isinstance(e,(InputError,RenameError)) else "读取来源或转换失败，请检查来源后重试。"),422


@app.after_request
def headers(r):
    r.headers.update({"Cache-Control":"no-store","Referrer-Policy":"no-referrer","X-Content-Type-Options":"nosniff",
                      "Content-Security-Policy":"default-src 'self'; img-src 'self' data:; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; object-src 'none'","X-Robots-Tag":"noindex"})
    return r


@app.get("/rules")
@app.get("/")
def index():return send_from_directory(assets,"index.html")


@app.get("/favicon.svg")
@app.get("/favicon.ico")
@app.get("/apple-touch-icon.png")
def brand_icon():return send_from_directory(assets,request.path.lstrip("/"))


@app.get("/assets/<name>")
def asset(name):
    check(name in {"app.js","style.css"},"资源不存在。")
    return send_from_directory(assets,name)


@app.get("/healthz")
def health():
    if request.args.get("egress") == "us":
        return "", 204 if request.headers.get("CF-IPCountry","").upper()=="US" else 403
    c=http.client.HTTPConnection("engine",25500,timeout=2)
    try:
        c.request("GET","/healthz");r=c.getresponse()
        if not (r.status == 200 and r.read(16).strip() == b"ok"):
            return "unavailable\n", 503
        if request.args.get("capabilities") != "1":
            return "ok\n", 200
        c.request("GET", "/version", headers={"Sec-Fetch-Mode": "cors", "Sec-Fetch-Dest": "empty"})
        r = c.getresponse()
        version = re.fullmatch(rb"(?:OmniSub|SubConverter-Extended) (v?[\w.+-]+) backend", r.read(512).strip())
        if r.status != 200 or version is None:
            return jsonify(error="无法确认本站后端版本。"), 503
        return jsonify(backend="OmniSub", version=version[1].decode(),
                       targets=sorted((targets - {"surge"}) | {"surge&ver=" + v for v in surge_versions}),
                       options=sorted(boolean_options | text_options | {"list"}),
                       option_targets={**option_targets, "list": sorted(yaml_targets)},
                       templates=[] if os.getenv("OMNISUB_SITE_CATALOG_ONLY")=="1" else templates)
    finally:c.close()


@app.post("/api/links")
def create():
    payload = request.get_json()
    check(isinstance(payload, dict), "转换参数无效。")
    action = payload.pop("action", "convert")
    if action == "preview_rename":
        check(set(payload) == {"rule", "names"}, "预览参数无效。")
        rule = payload["rule"]
        if isinstance(rule, dict) and rule.get("mode") == "smart":
            check(os.getenv("OMNISUB_SMART_ENABLED","1")=="1", "本站已暂停新建智能改名。")
            names = payload["names"]
            check(isinstance(names, list) and 0 < len(names) <= 512, "一次预览支持1至512个名称。")
            return jsonify(rows=allocate([{"name": n, "identity": n} for n in names], rule, b"sample-only"), final=False)
        return jsonify(rows=rename_names(rule, payload["names"]), final=False)
    check(action in ("convert", "diagnose", "preview_sources"), "转换操作无效。")
    template_pin = payload.pop("template_pin", None)
    snapshot = payload.pop("snapshot", None)
    check(snapshot is None or isinstance(snapshot, str), "预览标识无效。")
    if os.getenv("OMNISUB_SITE_CATALOG_ONLY")=="1" and payload.get("template") in ("default","direct","lan") and payload.get("target") in template_targets and not payload.get("list"):
        check(False,"此模板已停止新建。")
    if "template" not in payload and payload.get("target") in template_targets and not payload.get("list"):
        payload["template"] = center.preferred_template(payload["target"])
    d = recipe(payload)
    template_epoch = None
    entry=center.site_profile(d["template"]) if d.get("template","").startswith("site-") else None
    optional=bool(entry and not entry.get('locked') and site_profiles.has_site_routes(entry) and os.getenv('OMNISUB_ROUTE_DONORS') and template_pin is not None)
    if entry and (entry.get("locked") or optional):
        center.require(template_pin is not None and template_pin != "", "请提供模板 PIN。",401)
        template_epoch = center.verify_pin(template_pin)
        if optional:d["private_routes"]=True
    check(os.getenv("OMNISUB_SMART_ENABLED","1")=="1" or d.get("options",{}).get("rename_rule",{}).get("mode")!="smart","本站已暂停新建智能改名。")
    check(action!="preview_sources" or os.getenv("OMNISUB_PREVIEW_ENABLED","1")=="1", "本站已暂停新的整批预览。")
    owner = request.cookies.get("omnisub_preview") or secrets.token_urlsafe(32)
    originals = snapshots.get(snapshot, owner, d) if snapshot else None
    skips = Counter()
    def skip_fields():
        return {"skipped_count":sum(skips.values()), "skip_reasons":dict(skips)} if skips else {}
    mode = "node_list" if d["list"] else ("config" if d["target"] in template_targets else "subscription")
    output_fields = {"output_mode": mode}
    if mode == "config":
        ref = d.get("template","default")
        if entry:
            output_fields["template_title"] = entry["title"]
        elif ref in template_paths:
            output_fields["template_title"] = next(row["label"] for row in templates if row["id"] == ref)
        else:
            with center.db() as conn:
                row = conn.execute("SELECT title FROM versions WHERE id=? AND version=?", ref.split("@")).fetchone()
                if row: output_fields["template_title"] = row[0]
    if action == "preview_sources":
        originals = materialize(d) if originals is None else originals
        _, count, rows = build(d, originals, preview=True, skips=skips)
        token, expires = snapshots.put(owner, d, originals)
        response = jsonify(snapshot=token, expires_at=expires, count=count, target=d["target"], rows=rows, final=True, **skip_fields())
        response.set_cookie("omnisub_preview", owner, secure=True, httponly=True, samesite="Strict", max_age=300)
        return response
    protocols = Counter() if action == "diagnose" else None
    first_raw, count = build(d, originals, skips=skips, protocols=protocols)
    if action == "diagnose":
        return jsonify(status="ok", count=count, target=d["target"], **skip_fields(), **output_fields,
                       **({"by_protocol":dict(protocols)} if protocols and sum(protocols.values()) == count else {}),
                       **({"ver": d["ver"]} if "ver" in d else {}))
    if originals is not None:
        initial, _ = snapshots.put("export", d, [base64.b64encode(first_raw).decode()])
        d = {**d, "initial_snapshot": initial}
    if "rename_preset" in d:
        d = dict(d)
        remaining = {k:v for k,v in d.get("options",{}).items() if k != "rename_rule"}
        if remaining: d["options"] = remaining
        else: d.pop("options",None)
    if template_epoch: d["template_epoch"] = template_epoch
    token=link_seal().encrypt(json.dumps(d,ensure_ascii=False,separators=(",",":")).encode()).decode()
    check(len(token)<6500,"更新地址过长，请改用原订阅网址。")
    return jsonify(path="/s/"+token,count=count, **skip_fields(), **output_fields)


@app.get("/s/<token>")
@app.get("/sub",defaults={"token":None})
def feed(token):
    if token:
        try:
            decoded=json.loads(link_seal().decrypt(token.encode()))
            initial=decoded.pop("initial_snapshot", None)
            template_epoch=decoded.pop("template_epoch", None)
            private_routes=decoded.pop("private_routes",False)
            d=recipe(decoded, archived=True)
            if private_routes is True:d["private_routes"]=True
        except (InvalidToken,ValueError):return jsonify(error="更新地址无效。"),404
    else:
        q=request.args
        check(set(q)<={"url","target","list","ver","download"} and q.get("download","0") in {"0","1"} and all(len(q.getlist(k))==1 for k in q) and q.get("list","false") in {"true","false"}, "转换参数无效。")
        d=recipe({"sources":q.get("url","").replace("|","\n"),"target":q.get("target"),"list":q.get("list")=="true",**({"ver":q["ver"]} if "ver" in q else {})})
    if d.get("private_routes") or (d.get("template", "").startswith("site-") and center.site_profile(d["template"]).get("locked")):
        check(token and center.pin() and isinstance(template_epoch,str), "受限模板链接未授权或已失效。")
        with center.db() as c:
            check(hmac.compare_digest(template_epoch,center.epoch(c,create=False)), "受限模板链接未授权或已失效。")
    raw = None
    if token and initial:
        try: raw = base64.b64decode(snapshots.get(initial, "export", d)[0])
        except RenameError: pass  # Expired first-export cache: normal subscription refresh.
    if raw is None: raw,_=build(d)
    t = d["target"]
    ext = ("yaml" if t in yaml_targets else "json" if t in {"sssub", "singbox"}
           else "conf" if t in ini_sections else "txt")
    filename = d.get("options", {}).get("filename", "omnisub-"+d["target"]).strip()
    if not filename.lower().endswith("."+ext): filename += "."+ext
    delivery = "attachment" if request.args.getlist("download") == ["1"] else "inline"
    disposition = f'{delivery}; filename="omnisub-{t}.{ext}"'
    if "filename" in d.get("options", {}):
        disposition += "; filename*=UTF-8''" + quote(filename, safe="")
    return Response(raw,content_type="text/plain; charset=utf-8",headers={"Content-Disposition": disposition})

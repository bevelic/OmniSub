#!/usr/bin/env python3
"""Local-only private YAML acceptance. Reports counts and fixed categories only."""
import argparse
import copy
import json
import re
from pathlib import Path
import sys
import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'deploy' / 'omnisub-ui'))
import site_egress

def pattern(value):
    # Independent acceptance matcher: normalize only reviewed family fragments.
    class Matcher:
        def __init__(self, text):
            self.regex = re.compile(text)
            body = re.sub(r'^(?:\(\?[aiLmsux]+\))*', '', text)
            self.lock_family = body.startswith(('^🔒', '^(?!🔒)', '^[^🔒]'))

        def search(self, label):
            subject = ('🔒 ' + label if self.lock_family and '🔒' in label
                       and not label.startswith('🔒') else label)
            return self.regex.search(subject)
    return tuple(Matcher(fragment) for fragment in value.split('`'))


REMOVED = ('external-controller', 'external-controller-tls', 'secret', 'authentication',
           'bind-address', 'port', 'socks-port', 'redir-port', 'tproxy-port', 'external-ui',
           'external-ui-name', 'external-ui-url')
COLLECTIONS = ('proxies', 'proxy-providers', 'proxy-groups', 'rules', 'rule-providers')


def load(path):
    value = yaml.safe_load(Path(path).read_text())
    if not isinstance(value, dict):
        raise ValueError()
    return value


def compare(expected, actual, *, deployed=False, google=False, inline_inputs=False, original_names=None):
    source_expected = expected
    expected = copy.deepcopy(expected)
    failures = set()
    for key in COLLECTIONS:
        typ = dict if key.endswith('providers') else list
        if any(not isinstance(doc.get(key, typ()), typ) for doc in (expected, actual)):
            return {'passed': False, 'differences': ['invalid_collection_schema']}
    counts = lambda d: {k: len(d.get(k, [])) for k in COLLECTIONS}
    original_counts = counts(expected)
    if deployed:
        for key in REMOVED:
            expected.pop(key, None)
        expected['allow-lan'] = False
        if isinstance(expected.get('dns'), dict):
            expected['dns'].pop('listen', None)
    groups = actual.get('proxy-groups', [])
    google_group = None
    if google:
        extras = [g for g in groups if isinstance(g, dict) and g.get('name') == site_egress.POLICY]
        if len(extras) != 1 or groups[-1] != extras[0]:
            failures.add('google_group_missing_duplicate_or_misplaced')
        else:
            google_group = extras[0]
            allowed_keys = {'name', 'type', 'url', 'interval', 'lazy', 'proxies', 'expected-status'}
            if (set(google_group) - allowed_keys or google_group.get('type') != 'fallback'
                    or google_group.get('interval') != 60 or google_group.get('lazy') is not False
                    or not isinstance(google_group.get('proxies'), list)
                    or not isinstance(google_group.get('url'), str)):
                failures.add('google_group_schema_changed')
        def covered(rule):
            f = rule.split(',')
            if len(f) < 2:
                return False
            if f[0] == 'DOMAIN':
                return site_egress.google_domain(f[1])
            if f[0] == 'DOMAIN-SUFFIX':
                domain = f[1].lower().rstrip('.')
                return any('.'.join(domain.split('.')[i:]) in site_egress._SUFFIXES
                           for i in range(domain.count('.') + 1))
            return False
        expected['rules'] = [*site_egress._PREFIX, *(r for r in expected.get('rules', []) if not covered(r))]
        if 'dns' in expected:
            expected['dns'] = site_egress._dns(expected['dns'], site_egress.POLICY)
    def named(entries):
        result = {}
        for item in entries:
            if not isinstance(item, dict) or not isinstance(item.get('name'), str) or item['name'] in result:
                raise ValueError()
            result[item['name']] = item
        return result
    try:
        fixed = named(expected.get('proxies', [])); emitted = named(actual.get('proxies', []))
        named(expected.get('proxy-groups', [])); named(groups)
        for name, node in fixed.items():
            if name not in emitted:
                failures.add('fixed_node_missing')
                continue
            value = copy.deepcopy(emitted[name])
            # Stash site-egress tuning adds only this non-secret node field.
            if google_group and name in google_group.get('proxies', []) and 'benchmark-url' not in node:
                if value.get('benchmark-url') == google_group.get('url'):
                    value.pop('benchmark-url')
            if value != node:
                failures.add('fixed_node_fields_changed')
        if google_group and any(n not in emitted and n != 'REJECT' for n in google_group.get('proxies', [])):
            failures.add('google_group_dangling_member')
    except (ValueError, TypeError):
        failures.add('invalid_or_duplicate_named_entry')
    if inline_inputs:
        fixed_names = {n['name'] for n in expected.get('proxies', [])}
        incoming = [n for n in actual.get('proxies', []) if n.get('name') not in fixed_names]
        if original_names is not None and set(original_names) != {n['name'] for n in incoming}:
            failures.add('original_names_incomplete')
        expected.pop('proxy-providers', None)
        actual_index = {g.get('name'): g for g in groups if isinstance(g, dict)}
        known = {n.get('name') for n in actual.get('proxies', [])} | set(actual_index) | {'DIRECT', 'REJECT', 'REJECT-DROP', 'PASS'}
        for node in actual.get('proxies', []):
            if node.get('dialer-proxy') is not None and node['dialer-proxy'] not in known:
                failures.add('dangling_node_reference')
        for group in expected.get('proxy-groups', []):
            if not group.pop('use', None):
                continue
            include = pattern(group.pop('filter', ''))
            exclude = pattern(group.pop('exclude-filter')) if 'exclude-filter' in group else ()
            explicit = group.get('proxies', [])
            received = actual_index.get(group['name'], {}).get('proxies', [])
            if original_names is None:
                # Without original labels dynamic membership cannot be established.
                # Still preserve every explicit member and all non-member settings.
                if [x for x in received if x in explicit] != explicit:
                    failures.add('explicit_group_members_changed')
                group['proxies'] = received
            else:
                source = lambda label: original_names.get(label, label)
                imported = [n['name'] for expression in include for n in incoming if expression.search(source(n['name']))]
                assembled = list(dict.fromkeys(explicit + imported))
                if explicit and len(include) > 1:
                    ordered = [label for expression in include for label in assembled if expression.search(source(label))]
                    assembled = list(dict.fromkeys(ordered + assembled))
                group['proxies'] = [label for label in assembled if label != 'REJECT' and not any(e.search(source(label)) for e in exclude)] or ['REJECT']
        for group in groups:
            members = group.get('proxies', [])
            if len(members) != len(set(members)) or any(label not in known for label in members):
                failures.add('duplicate_or_dangling_group_member')
    actual_base_groups = [g for g in groups if not (google and isinstance(g, dict) and g.get('name') == site_egress.POLICY)]
    if expected.get('proxy-groups', []) != actual_base_groups:
        failures.add('proxy_groups_changed')
    for key in ('proxy-providers', 'rule-providers', 'sub-rules'):
        if expected.get(key, {}) != actual.get(key, {}):
            failures.add(key.replace('-', '_') + '_changed')
    if expected.get('rules', []) != actual.get('rules', []):
        failures.add('rules_changed')
    if expected.get('dns') != actual.get('dns'):
        failures.add('dns_changed')
    ignored = {*COLLECTIONS, 'dns', 'sub-rules'}
    if any(expected.get(k) != actual.get(k) for k in (expected.keys() | actual.keys()) - ignored):
        failures.add('top_level_fields_changed')
    if original_counts['rules'] and not actual.get('rules') and len(groups) < original_counts['proxy-groups']:
        failures.add('suspected_builtin_base_fallback')
    def delivery(d):
        return {'inline_nodes': len(d.get('proxies', [])), 'proxy_providers': len(d.get('proxy-providers', {})),
                'groups_using_providers': sum(bool(g.get('use')) for g in d.get('proxy-groups', []) if isinstance(g, dict)),
                'rules_using_providers': sum(isinstance(r, str) and r.startswith('RULE-SET,') for r in d.get('rules', []))}
    return {'passed': not failures, 'counts': {'expected': original_counts, 'actual': counts(actual)},
            'delivery': {'expected': delivery(source_expected), 'actual': delivery(actual)},
            'differences': sorted(failures), 'limitations': ['dynamic_members_not_verified_without_original_names'] if inline_inputs and original_names is None else []}


class QuietParser(argparse.ArgumentParser):
    def error(self, message):
        raise ValueError()


def main():
    # Do not let argparse or YAML errors disclose user-supplied paths or values.
    try:
        parser = QuietParser(add_help=False, exit_on_error=False)
        parser.add_argument('expected'); parser.add_argument('actual')
        parser.add_argument('--deployed', action='store_true')
        parser.add_argument('--google', action='store_true')
        parser.add_argument('--inline-inputs', action='store_true')
        parser.add_argument('--original-names')
        args, unknown = parser.parse_known_args()
        if unknown:
            raise ValueError()
        report = compare(load(args.expected), load(args.actual), deployed=args.deployed, google=args.google, inline_inputs=args.inline_inputs,
                         original_names=json.loads(Path(args.original_names).read_text()) if args.original_names else None)
        print(json.dumps(report, ensure_ascii=False))
        return 0 if report['passed'] else 1
    except (Exception, SystemExit):
        print(json.dumps({'passed': False, 'differences': ['input_or_options_invalid']}))
        return 2


if __name__ == '__main__':
    raise SystemExit(main())

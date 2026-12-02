#!/usr/bin/env python3
"""Explicit maintainer-only snapshot compiler. Never imported by the gateway."""
import argparse
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import urllib.request

REVISION = 'f3813aaebe12433cbbe0489cdc0fdec72e677aa7'
ROOTS = ('google', 'google-gemini', 'google-play', 'youtube')
OFFICIAL = {'goog': 'https://www.gstatic.com/ipranges/goog.json',
            'cloud': 'https://www.gstatic.com/ipranges/cloud.json'}
# The only regex rules in the pinned recursive source are regional subsets of
# these existing suffixes. Never silently discard a newly introduced regex.
REGEX_SUFFIXES = {
    r'^r+[0-9]+(---|\.)sn-(2x3|ni5|j5o)\w{5}\.googlevideo\.com$': 'googlevideo.com',
    r'^r+[0-9]+(---|\.)sn-(2x3|ni5|j5o)\w{5}\.xn--ngstr-lra8j\.com$': 'xn--ngstr-lra8j.com',
}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def normalize_domain(value):
    result = value.rstrip('.').lower().encode('idna').decode('ascii')
    if not result or len(result) > 253 or any(not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', label) for label in result.split('.')):
        raise ValueError(f'unsupported domain: {value!r}')
    return result


def compile_domains(read_source, roots=ROOTS):
    suffix, exact, regexes, hashes, visiting = set(), set(), set(), {}, set()
    def visit(name):
        if not re.fullmatch(r'[a-z0-9_-]+', name):
            raise ValueError('invalid include name')
        if name in visiting:
            raise ValueError('cyclic include: ' + name)
        if name in hashes:
            return
        visiting.add(name)
        content = read_source(name)
        hashes[name] = digest(content)
        for raw in content.decode('utf-8').splitlines():
            line = raw.split('#', 1)[0].strip()
            if not line:
                continue
            fields = line.split()
            token = fields[0]
            if token.startswith('include:'):
                # Attribute-filtered includes need actual upstream semantics;
                # fail rather than accidentally broadening a future snapshot.
                if len(fields) != 1:
                    raise ValueError('filtered includes require review: ' + line)
                visit(token[8:])
                continue
            if any(not field.startswith('@') for field in fields[1:]):
                raise ValueError('unrecognized source fields: ' + line)
            kind, value = token.split(':', 1) if ':' in token else ('domain', token)
            if kind == 'regexp':
                regexes.add(value)
            elif kind in ('domain', 'full'):
                (suffix if kind == 'domain' else exact).add(normalize_domain(value))
            else:
                raise ValueError('unsupported domain rule: ' + line)
        visiting.remove(name)
    for root in roots:
        visit(root)
    def covered(domain):
        return any('.'.join(domain.split('.')[i:]) in suffix for i in range(len(domain.split('.'))))
    for regex in regexes:
        if regex not in REGEX_SUFFIXES or not covered(REGEX_SUFFIXES[regex]):
            raise ValueError('uncovered regex requires review: ' + regex)
    compact = {domain for domain in suffix if not any('.'.join(domain.split('.')[i:]) in suffix for i in range(1, len(domain.split('.'))))}
    return sorted(compact), sorted(domain for domain in exact if not covered(domain)), hashes


def service_networks(goog, cloud):
    def networks(data):
        return [ipaddress.ip_network(row.get('ipv4Prefix') or row['ipv6Prefix'], strict=True) for row in data['prefixes']]
    owned, customers = networks(goog), networks(cloud)
    output = {4: [], 6: []}
    for version in (4, 6):
        remaining = list(ipaddress.collapse_addresses(n for n in owned if n.version == version))
        for customer in ipaddress.collapse_addresses(n for n in customers if n.version == version):
            next_ranges = []
            for network in remaining:
                if network.subnet_of(customer):
                    continue
                if customer.subnet_of(network):
                    next_ranges.extend(network.address_exclude(customer))
                else:
                    next_ranges.append(network)
            remaining = next_ranges
        output[version] = [str(n) for n in ipaddress.collapse_addresses(remaining)]
    return output


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source-dir', type=Path, help='local pinned domain-list-community checkout (data/ and LICENSE)')
    parser.add_argument('--revision', default=REVISION, help='explicit immutable 40-character upstream commit')
    parser.add_argument('--goog-json', type=Path)
    parser.add_argument('--cloud-json', type=Path)
    parser.add_argument('--archive-ip-inputs', action='store_true', help='retain exact public IP inputs for offline audit/regeneration')
    parser.add_argument('--download', action='store_true', help='explicitly allow public upstream downloads')
    parser.add_argument('--verify-metacubex', help='optional immutable meta-rules-dat commit to check domain coverage, without copying its data')
    parser.add_argument('--generated-date', default=datetime.now(timezone.utc).date().isoformat())
    parser.add_argument('--output-dir', type=Path, default=Path(__file__).parent)
    args = parser.parse_args()
    if not re.fullmatch(r'[0-9a-f]{40}', args.revision):
        parser.error('--revision must be an immutable full commit SHA')
    def fetch(url):
        if not args.download:
            parser.error('network access requires --download or complete local inputs')
        with urllib.request.urlopen(url, timeout=30) as response:
            return response.read()
    base = 'https://raw.githubusercontent.com/v2fly/domain-list-community/' + args.revision + '/'
    def source(name):
        return (args.source_dir / 'data' / name).read_bytes() if args.source_dir else fetch(base + 'data/' + name)
    suffix, exact, hashes = compile_domains(source)
    comparison = None
    if args.verify_metacubex:
        if not re.fullmatch(r'[0-9a-f]{40}', args.verify_metacubex):
            parser.error('--verify-metacubex must be an immutable full SHA')
        checked = {}
        for name in ('google', 'google-cn', 'google-gemini', 'google-play', 'youtube'):
            raw = fetch('https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/' + args.verify_metacubex + '/geo/geosite/' + name + '.list')
            checked[name] = digest(raw)
            for value in raw.decode().splitlines():
                domain = normalize_domain(value.removeprefix('+.'))
                suffix_match = any('.'.join(domain.split('.')[i:]) in suffix for i in range(len(domain.split('.'))))
                if not suffix_match and (value.startswith('+.') or domain not in exact):
                    raise ValueError('comparison domain is not covered: ' + name + ':' + value)
        comparison = {'revision': args.verify_metacubex, 'sha256': checked, 'result': 'all domain rules covered; data not copied'}
    license_data = (args.source_dir / 'LICENSE').read_bytes() if args.source_dir else fetch(base + 'LICENSE')
    if b'MIT License' not in license_data:
        raise ValueError('upstream license requires review')
    inputs = {key: file.read_bytes() if file else fetch(OFFICIAL[key]) for key, file in [('goog', args.goog_json), ('cloud', args.cloud_json)]}
    documents = {key: json.loads(value) for key, value in inputs.items()}
    ranges = service_networks(documents['goog'], documents['cloud'])
    snapshot = {'suffix': suffix, 'exact': exact, 'ipv4': ranges[4], 'ipv6': ranges[6], 'metadata': {
        'schema': 1, 'generated_date_utc': args.generated_date, 'metacubex_comparison': comparison, 'domain_revision': args.revision, 'domain_repository': 'https://github.com/v2fly/domain-list-community',
        'domain_license': 'MIT', 'roots': list(ROOTS), 'source_sha256': hashes,
        'ip_sources': {key: {'url': OFFICIAL[key], 'creationTime': documents[key].get('creationTime'), 'syncToken': documents[key].get('syncToken'), 'sha256': digest(inputs[key])} for key in inputs},
        'ip_method': 'ipset(goog.json) - ipset(cloud.json), IPv4 and IPv6; no ASN expansion',
    }}
    args.output_dir.mkdir(parents=True, exist_ok=True)
    encoded = json.dumps(snapshot, ensure_ascii=False, indent=2, sort_keys=True) + '\n'
    (args.output_dir / 'google_services_snapshot.json').write_text(encoded, encoding='utf-8')
    (args.output_dir / 'google_services_DLC_LICENSE.txt').write_bytes(license_data)
    if args.archive_ip_inputs:
        archive = args.output_dir / 'google_services_sources'
        archive.mkdir(exist_ok=True)
        for key, data in inputs.items():
            (archive / (key + '.json')).write_bytes(data)
    print(json.dumps({'suffix': len(suffix), 'exact': len(exact), 'ipv4': len(ranges[4]), 'ipv6': len(ranges[6]), 'json_bytes': len(encoded.encode())}))


if __name__ == '__main__':
    main()

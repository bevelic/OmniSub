"""Offline, precompiled Google service rules; see GOOGLE-SERVICES.md.

No resolver, HTTP client, scheduler, environment configuration or customer state is
used here. A caller must choose the policy and where to insert these rules.
"""
import json
from pathlib import Path

_SNAPSHOT = json.loads(Path(__file__).with_name('google_services_snapshot.json').read_text(encoding='utf-8'))


def routing_rules(policy, *, include_ips=True):
    """Return fresh Clash/Mihomo/Stash classical rules as plain strings.

    policy is a policy/group name, not a complete rule. Domain rules precede
    optional, shared Google service IP fallback rules. IPv6 is retained.
    """
    if not isinstance(policy, str) or not policy.strip() or any(c in policy for c in ',\r\n\x00'):
        raise ValueError('policy must be a nonempty rule policy without commas or control characters')
    if any(ord(c) < 32 or ord(c) == 127 for c in policy):
        raise ValueError('policy contains a control character')
    rules = [f'DOMAIN,{domain},{policy}' for domain in _SNAPSHOT['exact']]
    rules += [f'DOMAIN-SUFFIX,{domain},{policy}' for domain in _SNAPSHOT['suffix']]
    if include_ips:
        for key, kind in [('ipv4', 'IP-CIDR'), ('ipv6', 'IP-CIDR6')]:
            rules += [f'{kind},{network},{policy},no-resolve' for network in _SNAPSHOT[key]]
    return rules


def snapshot_metadata():
    """Return an independent provenance dictionary for inspection."""
    return json.loads(json.dumps(_SNAPSHOT['metadata']))

"""Compare saved DNS answers for shared addresses without querying the network."""
import argparse
from datetime import datetime
import ipaddress
import json
from pathlib import Path
import re

from inventory_diff import read_bounded_file


def extract(report, resolver):
    if (not isinstance(report, dict) or report.get('network_changes') is not False
            or report.get('automatic_route_change') is not False):
        raise ValueError('invalid report')
    name = report.get('domain')
    if (not isinstance(name, str) or len(name) > 253 or name != name.lower()
            or len(name.split('.')) < 2 or any(not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', label)
                                               for label in name.split('.'))):
        raise ValueError('invalid domain')
    value = report.get('created_at')
    if not isinstance(value, str) or not 1 <= len(value) <= 40:
        raise ValueError('invalid timestamp')
    timestamp = datetime.fromisoformat(value)
    if timestamp.tzinfo is None or timestamp.utcoffset() is None:
        raise ValueError('timestamp needs a timezone')
    kind = report.get('question_type')
    if kind not in ('A', 'AAAA') or not isinstance(report.get('results'), list) or len(report['results']) != 2:
        raise ValueError('invalid DNS results')
    matches = [item for item in report['results'] if isinstance(item, dict) and item.get('resolver') == resolver]
    if len(matches) != 1 or not isinstance(matches[0].get('result'), dict):
        raise ValueError('selected resolver has no usable answer')
    result = matches[0]['result']
    addresses = result.get('addresses')
    if (type(result.get('rcode')) is not int or result['rcode'] != 0 or result.get('truncated') is not False
            or not isinstance(addresses, list) or len(addresses) > 128):
        raise ValueError('incomplete or unsuccessful DNS answer')
    parsed = set()
    for address in addresses:
        if not isinstance(address, str):
            raise ValueError('invalid address')
        ip = ipaddress.ip_address(address)
        if ip.version != (4 if kind == 'A' else 6):
            raise ValueError('address family mismatch')
        parsed.add(str(ip))
    return name, timestamp, kind, parsed


def compare(first, second, resolver):
    resolver = str(ipaddress.IPv4Address(resolver))
    left = extract(first, resolver)
    right = extract(second, resolver)
    if left[0] == right[0] or left[2] != right[2]:
        raise ValueError('select different domains with the same question type')
    return {'domains': [left[0], right[0]], 'question_type': left[2], 'resolver': resolver,
            'sample_times': [left[1].isoformat(), right[1].isoformat()],
            'seconds_between_samples': abs((left[1] - right[1]).total_seconds()),
            'shared_addresses': sorted(left[3] & right[3]), 'network_changes': False,
            'note': ('Historical answers from one selected resolver only. Overlap can change; '
                     'absence of overlap does not rule it out. Actual routing and service identity are not verified.')}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('first', type=Path)
    parser.add_argument('second', type=Path)
    parser.add_argument('--resolver', required=True)
    args = parser.parse_args()
    try:
        reports = [json.loads(read_bounded_file(path, 65536, require_stable=True).decode('utf-8-sig'))
                   for path in (args.first, args.second)]
        print(json.dumps(compare(*reports, args.resolver), ensure_ascii=False, indent=2))
    except (OSError, UnicodeError, ValueError, TypeError, OverflowError) as exc:
        parser.exit(1, 'DNS overlap review failed: ' + type(exc).__name__ + '\n')


if __name__ == '__main__':
    main()

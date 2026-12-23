"""Evaluate saved comparison history for manual review; never access the network."""
import argparse
from datetime import datetime, timedelta, timezone
import ipaddress
import json
from pathlib import Path
import re

from export_selection import domain_name
from inventory_diff import read_bounded_file
from private_file import write_private_new

MAX_COMPARISONS = 100
TRANSPORT_ERRORS = frozenset({'TimeoutError', 'ConnectionResetError', 'ConnectionAbortedError', 'BrokenPipeError'})
VISIBLE_ERRORS = TRANSPORT_ERRORS | frozenset({'SSLError', 'SSLCertVerificationError'})


class IncomparableComparisons(ValueError):
    """Saved checks target different domains, addresses or interface pairs."""


def _time(value):
    if not isinstance(value, str) or not 1 <= len(value) <= 40:
        raise ValueError('missing or invalid timestamp')
    parsed = datetime.fromisoformat(value)
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError('timestamp needs a timezone')
    return parsed


def _usable_path(observation):
    return (isinstance(observation, dict) and observation.get('egress_stable') is True
            and observation.get('error') is None)


def has_browser_challenge(observation):
    attempts = observation.get('attempts') if isinstance(observation, dict) else None
    return (isinstance(attempts, list) and 1 <= len(attempts) <= 3
            and any(isinstance(attempt, dict) and attempt.get('browser_challenge') is True for attempt in attempts))


def _statuses(observation):
    if not _usable_path(observation) or has_browser_challenge(observation):
        return None
    attempts = observation.get('attempts')
    if not isinstance(attempts, list) or not 1 <= len(attempts) <= 3:
        return None
    statuses = []
    for attempt in attempts:
        if not isinstance(attempt, dict) or attempt.get('redirect_host') or attempt.get('error'):
            return None
        status = attempt.get('http_status')
        if not isinstance(status, int) or isinstance(status, bool) or not 100 <= status <= 599:
            return None
        statuses.append(status)
    return statuses


def _first_outcome(observation):
    statuses = _statuses(observation)
    if statuses is not None:
        if all(200 <= status < 300 for status in statuses):
            return 'root_2xx'
        if all(status in (403, 451) for status in statuses):
            return 'http_denied'
        return None
    if not _usable_path(observation) or has_browser_challenge(observation):
        return None
    attempts = observation.get('attempts')
    if (not isinstance(attempts, list) or not 1 <= len(attempts) <= 3
            or any(not isinstance(attempt, dict) or attempt.get('redirect_host')
                   or attempt.get('http_status') is not None
                   or attempt.get('error') not in TRANSPORT_ERRORS for attempt in attempts)):
        return None
    return 'transport_error'


def _visible_errors(observation):
    attempts = observation.get('attempts') if isinstance(observation, dict) else None
    if not isinstance(attempts, list) or not 1 <= len(attempts) <= 3:
        return []
    return sorted({attempt['error'] for attempt in attempts if isinstance(attempt, dict)
                   and isinstance(attempt.get('error'), str) and attempt['error'] in VISIBLE_ERRORS})


def _failure_signature(observation, outcome):
    """Require one exact failure type rather than collapsing unrelated symptoms."""
    attempts = observation.get('attempts', []) if isinstance(observation, dict) else []
    if outcome == 'http_denied':
        values = {attempt.get('http_status') for attempt in attempts}
    elif outcome == 'transport_error':
        values = {attempt.get('error') for attempt in attempts}
    else:
        return None
    return next(iter(values)) if len(values) == 1 else None


def _persistence(records, state, gap, now):
    """Distinguish a recent, spaced pattern from fast retries. Never infer the cause."""
    if state == 'first_interface_root_responded_latest':
        return 'latest_responded'
    if state not in ('waiting_for_spacing', 'repeated_difference_manual_review'):
        return 'not_comparable'
    if (now - records[-1][0]).total_seconds() > 1800:
        return 'repeat_after_delay'
    if len(records) < 3:
        return 'insufficient_samples'
    recent = records[-3:]
    if (now - recent[0][0]).total_seconds() > 86400:
        return 'repeat_after_delay'
    if any((b[0] - a[0]).total_seconds() < max(gap, 300) for a, b in zip(recent, recent[1:])):
        return 'too_close'
    if state != 'repeated_difference_manual_review':
        return 'not_comparable'
    return 'persistent_http_denial' if recent[-1][2] == 'http_denied' else 'persistent_transport_failure'


def evaluate(comparisons, minimum_gap_seconds, now, max_age_seconds):
    """Assess historical snapshots, not current reachability or blocking cause.

    The caller explicitly chooses the spacing; no automatic action follows.
    Each snapshot must use the same domain, address and ordered interfaces.
    """
    if not isinstance(comparisons, list) or not 1 <= len(comparisons) <= MAX_COMPARISONS:
        raise ValueError('expected 1 to 100 comparisons')
    if (not isinstance(minimum_gap_seconds, int) or isinstance(minimum_gap_seconds, bool)
            or not 1 <= minimum_gap_seconds <= 86400):
        raise ValueError('spacing must be from 1 to 86400 seconds')
    if (not isinstance(max_age_seconds, int) or isinstance(max_age_seconds, bool)
            or not 1 <= max_age_seconds <= 604800):
        raise ValueError('maximum age must be from 1 to 604800 seconds')
    if max_age_seconds < minimum_gap_seconds:
        raise ValueError('maximum age must allow the requested spacing')
    now = _time(now)
    records, signature = [], None
    for data in comparisons:
        if not isinstance(data, dict) or data.get('automatic_route_change') is not False:
            raise ValueError('invalid comparison')
        domain = domain_name(data.get('domain'))
        if data.get('domain') != domain:
            raise ValueError('domain must be canonical')
        address = ipaddress.ip_address(data.get('target_address'))
        if address.version != 4 or not address.is_global or address.is_multicast:
            raise ValueError('expected a public IPv4 target')
        observations = data.get('observations')
        if not isinstance(observations, list) or len(observations) != 2 or any(not isinstance(x, dict) for x in observations):
            raise ValueError('expected two observations')
        interfaces = [x.get('interface') for x in observations]
        if (any(not isinstance(x, str) or not re.fullmatch(r'[A-Za-z0-9_.-]{1,15}', x) for x in interfaces)
                or interfaces[0] == interfaces[1]):
            raise ValueError('invalid interfaces')
        current = (domain, str(address), *interfaces)
        if signature is None:
            signature = current
        if current != signature:
            raise IncomparableComparisons('comparisons are not comparable')
        records.append((_time(data.get('started_at')), data, _first_outcome(observations[0]), _statuses(observations[1])))
    records.sort(key=lambda x: x[0])
    if len({r[0] for r in records}) != len(records):
        raise ValueError('duplicate comparison timestamps')
    latest = records[-1]
    direct, vpn = latest[2], latest[3]
    age = (now - latest[0]).total_seconds()
    if age < 0:
        state = 'inconclusive_future_timestamp'
    elif age > max_age_seconds:
        state = 'stale_history'
    elif direct == 'root_2xx':
        state = 'first_interface_root_responded_latest'
    elif (now - records[0][0]).total_seconds() > max_age_seconds:
        state = 'stale_history'
    elif any(r[1].get('egress_distinct') is not True or r[2] is None or r[3] is None for r in records):
        state = 'inconclusive'
    elif (any(r[2] not in ('http_denied', 'transport_error') or not all(200 <= status < 300 for status in r[3]) for r in records)
          or len({r[2] for r in records}) != 1):
        state = 'inconclusive'
    elif (any(_failure_signature(r[1]['observations'][0], r[2]) is None for r in records)
          or len({_failure_signature(r[1]['observations'][0], r[2]) for r in records}) != 1):
        state = 'inconclusive'
    elif len(records) < 2 or (latest[0] - records[0][0]).total_seconds() < minimum_gap_seconds:
        state = 'waiting_for_spacing'
    else:
        state = 'repeated_difference_manual_review'
    next_check = None
    if state == 'waiting_for_spacing':
        try:
            next_time = latest[0] + timedelta(seconds=minimum_gap_seconds)
            expiry_time = records[0][0] + timedelta(seconds=max_age_seconds)
            if next_time > expiry_time:
                state = 'inconclusive'
            else:
                next_check = next_time.isoformat()
        except OverflowError:
            state = 'inconclusive'
    last_response = next((record[0].isoformat() for record in reversed(records)
                          if record[2] == 'root_2xx'), None)
    evidence = [{'started_at': record[0].isoformat(), 'first_outcome': record[2] or 'unknown',
                 'first_statuses': _statuses(record[1]['observations'][0]),
                 'second_statuses': record[3],
                 'first_error_types': _visible_errors(record[1]['observations'][0]),
                 'egress_distinct': record[1].get('egress_distinct') if type(record[1].get('egress_distinct')) is bool else None}
                for record in records]
    return {'state': state, 'domain': signature[0], 'target_address': signature[1],
            'first_interface': signature[2], 'second_interface': signature[3],
            'comparison_count': len(records), 'earliest_started_at': records[0][0].isoformat(),
            'latest_started_at': latest[0].isoformat(), 'last_first_interface_root_2xx_at': last_response,
            'failure_kind': direct if state in ('waiting_for_spacing', 'repeated_difference_manual_review') else None,
            'evidence': evidence,
            'persistence_hint': _persistence(records, state, minimum_gap_seconds, now),
            'next_check_not_before': next_check,
            'minimum_gap_seconds': minimum_gap_seconds, 'max_age_seconds': max_age_seconds,
            'network_changes': False,
            'automatically_approved': False, 'blocking_confirmed': False,
            'target_route_verified': False, 'service_content_verified': False,
            'same_network_verified': False, 'first_is_direct_verified': False,
            'note': ('Historical HTTPS root responses, using caller-provided clock and age limits only. Interface names and egress checks do not prove the target path; '
                     'a response does not prove the whole service works. No cause or route change is established.')}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('comparisons', nargs='+', type=Path)
    parser.add_argument('--gap-seconds', type=int, required=True)
    parser.add_argument('--max-age-seconds', type=int, required=True)
    parser.add_argument('--out', type=Path, help='optional new local report file; never overwritten')
    args = parser.parse_args()
    try:
        if len(args.comparisons) > 20:
            raise ValueError('at most 20 saved comparisons')
        payloads = [read_bounded_file(path, 128 * 1024, require_stable=True) for path in args.comparisons]
        if sum(map(len, payloads)) > 1024 * 1024:
            raise ValueError('comparison files exceed size limit')
        data = [json.loads(payload.decode('utf-8-sig')) for payload in payloads]
        result = evaluate(data, args.gap_seconds, datetime.now(timezone.utc).isoformat(), args.max_age_seconds)
        output = json.dumps(result, ensure_ascii=False, indent=2) + '\n'
        if args.out is None:
            print(output, end='')
        else:
            write_private_new(args.out, output)
            print('Local review saved; no network or routing settings changed.')
    except (OSError, UnicodeError, ValueError, TypeError, OverflowError) as exc:
        parser.exit(1, 'Confirmation review failed: ' + type(exc).__name__ + '\n')


if __name__ == '__main__':
    main()

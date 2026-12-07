"""Explicit, bounded comparison of part of a saved list; never change routes."""
import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time

from compare_selected import validate_interfaces
from confirmation import evaluate
from confirmation_runner import bounded_measure
from export_selection import domain_name
from inventory_diff import load_snapshot, normalize, snapshot_fingerprint
from private_file import write_private_new
from recovery_review import assess

MAX_DOMAINS = 30
MIN_SPACING = 300
MAX_SECONDS = 1800
MAX_COMPARISON_BYTES = 16 * 1024
MAX_REPORT_BYTES = 2 * 1024 * 1024


def prepare(snapshot, group, names=None, offset=0):
    groups = normalize(snapshot)
    if not isinstance(group, str) or group not in groups:
        raise ValueError('saved group is not available')
    entries = groups[group]['entries']
    if not isinstance(offset, int) or isinstance(offset, bool) or not 0 <= offset <= 30000:
        raise ValueError('invalid batch offset')
    eligible, skipped = [], 0
    for entry in sorted(entries):
        try:
            if domain_name(entry) != entry:
                raise ValueError('noncanonical name')
            eligible.append(entry)
        except ValueError:
            skipped += 1
    if names is None:
        if offset > len(eligible):
            raise ValueError('batch offset is beyond saved entries')
        selected = eligible[offset:offset + MAX_DOMAINS]
        next_offset = offset + len(selected) if offset + len(selected) < len(eligible) else None
    else:
        if offset:
            raise ValueError('explicit names cannot be combined with batch offset')
        if not isinstance(names, list) or not 1 <= len(names) <= MAX_DOMAINS:
            raise ValueError('select one to thirty domains')
        if len(set(names)) != len(names) or any(name not in eligible for name in names):
            raise ValueError('selected domain is not eligible in the saved group')
        selected = names[:]
        next_offset = None
    return {'group': group, 'selected': selected, 'eligible_total': len(eligible),
            'not_selected': len(eligible) - len(selected), 'skipped_special_or_invalid': skipped,
            'window_offset': offset if names is None else None, 'next_offset': next_offset,
            'snapshot_fingerprint': snapshot_fingerprint(snapshot),
            'network_changes': False, 'snapshot_freshness_verified': False,
            'note': 'Saved configuration only; group, route and current state are not verified.'}


def run(plan, first, second, *, seconds=1200, probe=bounded_measure,
        clock=time.monotonic, sleep=time.sleep, utcnow=lambda: datetime.now(timezone.utc),
        spacing=MIN_SPACING, pace_seconds=2):
    """Explicit active probes, one at a time; partial data never authorizes changes."""
    if (not isinstance(seconds, int) or isinstance(seconds, bool) or not 60 <= seconds <= MAX_SECONDS
            or not isinstance(spacing, int) or isinstance(spacing, bool) or not MIN_SPACING <= spacing <= 600
            or not isinstance(pace_seconds, int) or isinstance(pace_seconds, bool) or not 2 <= pace_seconds <= 60):
        raise ValueError('invalid time limits')
    if (not isinstance(plan, dict) or plan.get('network_changes') is not False
            or not isinstance(plan.get('group'), str) or not 1 <= len(plan['group']) <= 253
            or not isinstance(plan.get('selected'), list) or not 1 <= len(plan['selected']) <= MAX_DOMAINS):
        raise ValueError('empty or invalid plan')
    names = plan['selected']
    if len(set(names)) != len(names) or any(domain_name(name) != name for name in names):
        raise ValueError('invalid selected names')
    if (any(not isinstance(plan.get(key), int) or isinstance(plan[key], bool) or not 0 <= plan[key] <= 30000
            for key in ('eligible_total', 'not_selected', 'skipped_special_or_invalid'))
            or plan['eligible_total'] != len(names) + plan['not_selected']):
        raise ValueError('invalid plan counts')
    validate_interfaces(first, second)
    histories = {name: [] for name in names}
    errors = {}
    starts = {}
    start = clock()
    deadline = start + seconds
    previous_tick = start
    next_probe = start
    reason = 'completed'
    try:
        for _round in range(3):
            for name in names:
                if name in errors:
                    continue
                while True:
                    current = clock()
                    if current < previous_tick:
                        reason = 'clock_changed'
                        break
                    previous_tick = current
                    if current >= deadline:
                        reason = 'time_limit'
                        break
                    due = max(next_probe, starts.get(name, start - spacing) + spacing)
                    wait = due - current
                    if wait <= 0:
                        break
                    sleep(min(wait, deadline - current, 5))
                if reason != 'completed':
                    break
                starts[name] = current
                try:
                    item = probe(name, first, second, timeout_seconds=min(45, deadline - current))
                    if len(json.dumps(item, ensure_ascii=False).encode('utf-8')) > MAX_COMPARISON_BYTES:
                        raise ValueError('comparison exceeds local limit')
                    review = evaluate([item], spacing, utcnow().isoformat(), 86400)
                    if (review['domain'] != name or review['first_interface'] != first
                            or review['second_interface'] != second):
                        raise ValueError('comparison target changed')
                    histories[name].append(item)
                    if any(attempt.get('http_status') == 429
                           for observation in item['observations']
                           for attempt in observation.get('attempts', []) if isinstance(attempt, dict)):
                        errors[name] = 'RateLimited'
                except (OSError, ValueError, TypeError, OverflowError, subprocess.TimeoutExpired) as exc:
                    errors[name] = type(exc).__name__
                finished = clock()
                if finished < current:
                    reason = 'clock_changed'
                    break
                previous_tick = finished
                next_probe = finished + pace_seconds
                if finished >= deadline:
                    reason = 'time_limit'
                    break
            if reason != 'completed':
                break
    except KeyboardInterrupt:
        # bounded_measure terminates its child before propagating interruption.
        reason = 'interrupted'
    results = []
    for name in names:
        items = histories[name]
        state = 'probe_failed' if name in errors else 'incomplete'
        if reason == 'completed' and name not in errors and items:
            series = {'network_changes': False, 'automatically_approved': False, 'error_type': None,
                      'review': {'network_changes': False, 'automatically_approved': False,
                                 'blocking_confirmed': False}, 'comparisons': items}
            try:
                state = assess(series, utcnow().isoformat(), spacing_seconds=spacing)['state']
            except (ValueError, TypeError, OverflowError):
                state = 'incomparable'
        results.append({'domain': name, 'state': state, 'error_type': errors.get(name),
                        'comparisons': items})
    return {'source_group': plan['group'], 'created_at': utcnow().isoformat(),
            'eligible_total': plan['eligible_total'], 'not_selected': plan['not_selected'],
            'skipped_special_or_invalid': plan['skipped_special_or_invalid'],
            'window_offset': plan.get('window_offset'), 'next_offset': plan.get('next_offset'),
            'snapshot_fingerprint': plan.get('snapshot_fingerprint'),
            'reason': reason, 'results': results, 'network_changes': False,
            'automatically_approved': False, 'automatic_removal_allowed': False,
            'actual_route_verified': False, 'snapshot_freshness_verified': False,
            'note': ('Explicit active checks only. Saved group, target route, service content and history are not verified. '
                     'No route or list is changed; results require manual review.')}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('snapshot', type=Path)
    parser.add_argument('--group', required=True)
    parser.add_argument('--domain', action='append', dest='domains')
    parser.add_argument('--offset', type=int, default=0, help='start a later batch within the same saved snapshot')
    parser.add_argument('--expect-snapshot', help='fingerprint from the prior batch, required for later offsets')
    parser.add_argument('--first-interface')
    parser.add_argument('--second-interface')
    parser.add_argument('--seconds', type=int, default=1200)
    parser.add_argument('--execute', action='store_true', help='explicitly send active network probes')
    parser.add_argument('--out', type=Path, help='new local result file; required for execution')
    args = parser.parse_args()
    previous_handler = signal.getsignal(signal.SIGTERM)
    def stop_on_signal(_signum, _frame):
        raise KeyboardInterrupt
    signal.signal(signal.SIGTERM, stop_on_signal)
    try:
        plan = prepare(load_snapshot(args.snapshot), args.group, args.domains, args.offset)
        if args.offset and args.expect_snapshot != plan['snapshot_fingerprint']:
            raise ValueError('later batch requires matching saved-snapshot fingerprint')
        if not args.execute:
            print(json.dumps(plan, ensure_ascii=False, indent=2))
            return 0
        if not args.out or not args.first_interface or not args.second_interface or os.path.lexists(args.out):
            raise ValueError('execution requires two interfaces and a new output file')
        result = run(plan, args.first_interface, args.second_interface, seconds=args.seconds)
        output = json.dumps(result, ensure_ascii=False, indent=2) + '\n'
        if len(output.encode('utf-8')) > MAX_REPORT_BYTES:
            raise ValueError('maintenance report exceeds local limit')
        write_private_new(args.out, output)
        print('Local report saved; no router settings changed.' if result['reason'] == 'completed' else
              'Partial local report saved; no router settings changed.')
        return 0 if result['reason'] == 'completed' and not any(
            item['error_type'] or item['state'] == 'incomparable' for item in result['results']) else 2
    except KeyboardInterrupt:
        print('Stopped; no router settings changed. Partial results were not saved.', file=sys.stderr)
        return 130
    except (OSError, UnicodeError, ValueError, TypeError, OverflowError) as exc:
        parser.exit(1, 'Maintenance scan failed: ' + type(exc).__name__ + '\n')
    finally:
        signal.signal(signal.SIGTERM, previous_handler)


if __name__ == '__main__':
    raise SystemExit(main())

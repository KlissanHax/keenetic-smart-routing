"""Explicit, bounded comparison of part of a saved list; never change routes."""
import argparse
import hashlib
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import time

from compare_selected import validate_interfaces
from confirmation import _time, evaluate
from interface_compare import bounded_measure
from export_selection import domain_name
from inventory_diff import load_snapshot, normalize, read_bounded_file, snapshot_fingerprint
from private_file import write_private_new
from recovery_review import assess

MAX_DOMAINS = 30
MIN_SPACING = 300
MAX_SECONDS = 1800
MAX_COMPARISON_BYTES = 16 * 1024
MAX_REPORT_BYTES = 2 * 1024 * 1024
MAX_CONSECUTIVE_FAILURES = 3
DEFAULT_PACE = 2


def eligible_entries(entries):
    eligible, skipped = [], 0
    for entry in sorted(entries):
        try:
            if domain_name(entry) != entry:
                raise ValueError('noncanonical name')
            eligible.append(entry)
        except ValueError:
            skipped += 1
    return eligible, skipped


def sequence_summary(groups, selected_groups):
    """Plan a serial traversal of normalized groups, without starting probes."""
    if (not isinstance(selected_groups, list) or not selected_groups
            or any(not isinstance(name, str) or name not in groups for name in selected_groups)
            or len(set(selected_groups)) != len(selected_groups)):
        raise ValueError('expected distinct saved groups')
    unique = set()
    rows = []
    batches = []
    for group in selected_groups:
        eligible, skipped = eligible_entries(groups[group]['entries'])
        duplicate_count = len(unique.intersection(eligible))
        unique.update(eligible)
        first = len(batches)
        for offset in range(0, len(eligible), MAX_DOMAINS):
            batches.append({'group': group, 'offset': offset, 'count': min(MAX_DOMAINS, len(eligible) - offset)})
        rows.append({'group': group, 'eligible': len(eligible), 'skipped': skipped,
                     'also_in_prior_groups': duplicate_count, 'batch_count': len(batches) - first})
    count = sum(row['eligible'] for row in rows)
    ideal_seconds = sum(2 * MIN_SPACING + (part['count'] - 1) * DEFAULT_PACE for part in batches)
    return {'groups': rows, 'batches': batches, 'unique_domains': len(unique),
            'ideal_full_pass_seconds': ideal_seconds,
            'duplicate_rows': count - len(unique), 'maximum_comparisons': 3 * count,
            'network_changes': False, 'probes_started': False, 'automatic_removal_allowed': False}


def prepare(snapshot, group, names=None, offset=0):
    groups = normalize(snapshot)
    if not isinstance(group, str) or group not in groups:
        raise ValueError('saved group is not available')
    entries = groups[group]['entries']
    if not isinstance(offset, int) or isinstance(offset, bool) or not 0 <= offset <= 30000:
        raise ValueError('invalid batch offset')
    eligible, skipped = eligible_entries(entries)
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


def batch_digest(plan):
    payload = {'kind': 'maintenance-batch-v1', **{key: plan[key] for key in
               ('group', 'selected', 'snapshot_fingerprint', 'window_offset')}}
    return hashlib.sha256(json.dumps(payload, sort_keys=True, ensure_ascii=True,
                                     separators=(',', ':')).encode('ascii')).hexdigest()


def checked_notes(snapshot, group, notes_path, report_path, now):
    """Validate all decisions against the exact saved report and its snapshot."""
    from manual_apply import unique_fields
    raw = read_bounded_file(report_path, MAX_REPORT_BYTES, require_stable=True)
    report = json.loads(raw.decode('utf-8-sig'), object_pairs_hook=unique_fields)
    raw_notes = read_bounded_file(notes_path, 32768, require_stable=True)
    notes = json.loads(raw_notes.decode('utf-8-sig'), object_pairs_hook=unique_fields)
    if (not isinstance(notes, dict) or set(notes) != {'kind', 'group', 'snapshot', 'report_sha256',
            'created_at', 'choices', 'network_changes', 'automatic_removal_allowed'}
            or notes['kind'] != 'audit-notes-v1' or notes['group'] != group
            or notes['snapshot'] != snapshot_fingerprint(snapshot)
            or notes['report_sha256'] != hashlib.sha256(raw).hexdigest()
            or notes['network_changes'] is not False or notes['automatic_removal_allowed'] is not False
            or not isinstance(notes['choices'], list) or not isinstance(report, dict)):
        raise ValueError('incompatible decisions')
    original, checked = _validate_saved_batch(snapshot, group, report, now)
    if (not checked['created_at'] <= _time(notes['created_at']) <= now
            or len(notes['choices']) != len(original['selected'])):
        raise ValueError('incomplete or mistimed decisions')
    for domain, row in zip(original['selected'], notes['choices']):
        if (not isinstance(row, dict) or set(row) != {'domain', 'decision'} or row['domain'] != domain
                or row['decision'] not in ('keep', 'review_for_removal', 'recheck')):
            raise ValueError('unexpected decision')
    return notes, report, checked


def recheck_plan(snapshot, group, notes_path, report_path, now):
    """Only turn explicit rechecks into a new probe plan. Notes never authorize edits."""
    notes, _, checked = checked_notes(snapshot, group, notes_path, report_path, now)
    selected, delayed = [], []
    for row in notes['choices']:
        domain = row['domain']
        if row['decision'] == 'recheck':
            if checked['errors'].get(domain) in ('RateLimited', 'DeferredRateLimit'):
                delayed.append(domain)
            else:
                selected.append(domain)
    if not selected:
        raise ValueError('no eligible rechecks')
    return dict(prepare(snapshot, group, selected), deferred_rate_limited=delayed)


def resume_plan(snapshot, group, report, now):
    """Rebuild the original selection and validate samples before reusing them."""
    if not isinstance(report, dict) or report.get('reason') not in ('interrupted', 'time_limit'):
        raise ValueError('resume requires an interrupted or timed-out report')
    plan, checked = _validate_saved_batch(snapshot, group, report, now)
    if checked['paths_unverified']:
        raise ValueError('unverified paths require a fresh batch')
    return plan, checked


def checkpoint_round(report):
    if 'checkpoint_round' not in report:
        return None
    number = report['checkpoint_round']
    if type(number) is not int or number not in (1, 2) or report.get('reason') != 'interrupted':
        raise ValueError('invalid checkpoint')
    for row in report['results']:
        if (not isinstance(row, dict) or not isinstance(row.get('comparisons'), list)
                or len(row['comparisons']) > number
                or (row.get('error_type') is None and len(row['comparisons']) != number)):
            raise ValueError('inconsistent checkpoint round')
    return number


def _validate_saved_batch(snapshot, group, report, now):
    if any(report.get(key) is not False for key in ('network_changes', 'automatically_approved',
           'automatic_removal_allowed', 'actual_route_verified', 'snapshot_freshness_verified')):
        raise ValueError('invalid report metadata')
    if report.get('source_group') != group or report.get('snapshot_fingerprint') != snapshot_fingerprint(snapshot):
        raise ValueError('group or saved snapshot changed')
    rows = report.get('results')
    if not isinstance(rows, list) or not 1 <= len(rows) <= MAX_DOMAINS or not all(isinstance(r, dict) for r in rows):
        raise ValueError('invalid saved batch')
    checkpoint_round(report)
    names = [row.get('domain') for row in rows]
    if 'window_offset' not in report or 'next_offset' not in report:
        raise ValueError('report lacks batch position')
    offset = report['window_offset']
    plan = prepare(snapshot, group, names) if offset is None else prepare(snapshot, group, offset=offset)
    if names != plan['selected'] or any(type(report.get(key)) is not type(plan[key]) or report[key] != plan[key]
            for key in ('eligible_total', 'not_selected', 'skipped_special_or_invalid', 'next_offset')):
        raise ValueError('saved batch no longer matches selection')
    created = _time(report.get('created_at'))
    if not 0 <= (now - created).total_seconds() <= 86400:
        raise ValueError('report timestamp is stale or in the future')
    pair = report.get('interfaces')
    spacing = report.get('spacing_seconds', MIN_SPACING)
    if type(spacing) is not int or not MIN_SPACING <= spacing <= 600:
        raise ValueError('invalid saved interval')
    if pair is not None and (not isinstance(pair, list) or len(pair) != 2 or pair[0] == pair[1] or
            not all(isinstance(v, str) and re.fullmatch(r'[A-Za-z0-9_.-]{1,15}', v) for v in pair)):
        raise ValueError('invalid saved interface pair')
    histories, errors = {}, {}
    for row in rows:
        if 'error_type' not in row:
            raise ValueError('missing row outcome')
        name, items, error = row['domain'], row.get('comparisons'), row['error_type']
        if not isinstance(items, list) or len(items) > 3 or (error is not None and
                (not isinstance(error, str) or not 1 <= len(error) <= 80)):
            raise ValueError('invalid saved observations')
        previous = None
        for item in items:
            if len(json.dumps(item, ensure_ascii=False).encode('utf-8')) > MAX_COMPARISON_BYTES:
                raise ValueError('saved comparison exceeds limit')
            review = evaluate([item], spacing, now.isoformat(), 86400)
            sample_pair = [review['first_interface'], review['second_interface']]
            if pair is None:
                pair = sample_pair
            stamp = _time(item['started_at'])
            if (review['domain'] != name or sample_pair != pair or stamp > created or
                    (now - stamp).total_seconds() > 86400 or
                    previous is not None and (stamp - previous).total_seconds() < spacing):
                raise ValueError('saved observations differ in time, domain or interface')
            previous = stamp
            if has_rate_limit(item):
                error = 'RateLimited'
        histories[name] = list(items)
        if error is not None:
            errors[name] = error
    if pair is None:
        raise ValueError('older report has no sample identifying the interfaces')
    unreliable = any(paths_unverified(item) for items in histories.values() for item in items)
    return plan, {'interfaces': pair, 'histories': histories, 'errors': errors,
                  'paths_unverified': unreliable,
                  'created_at': created, 'spacing': spacing}


def check_step(snapshot, batch, report, now, pair, previous_end, *, allow_inconclusive=False, rate_limits=None):
    """Check one new batch against the cursor without rereading completed batches."""
    status, inconclusive = 'next_batch', 0
    reason = report.get('reason')
    if (reason not in ('completed', 'time_limit', 'interrupted', 'paths_unverified', 'probe_failures')
            or report.get('window_offset') != batch['offset']):
        raise ValueError('wrong sequence position or outcome')
    _, checked = _validate_saved_batch(snapshot, batch['group'], report, now)
    if pair is not None and pair != checked['interfaces']:
        raise ValueError('interface order changed across sequence')
    pair = checked['interfaces']
    if previous_end is not None and (checked['created_at'] < previous_end or any(
            _time(item['started_at']) < previous_end
            for items in checked['histories'].values() for item in items)):
        raise ValueError('overlapping or reversed report times')
    previous_end = checked['created_at']
    deferred = set()
    if rate_limits is not None:
        for name, items in checked['histories'].items():
            error = checked['errors'].get(name)
            if name in rate_limits:
                if items or error != 'DeferredRateLimit':
                    raise ValueError('repeated request after rate limit')
                deferred.add(name)
            elif error == 'RateLimited' and items and has_rate_limit(items[-1]):
                if any(has_rate_limit(item) for item in items[:-1]):
                    raise ValueError('rate limit was ignored')
                deferred.add(name)
    if reason == 'probe_failures' or set(checked['errors']) - deferred:
        return 'review_required', pair, previous_end, 0
    if reason == 'paths_unverified' or checked['paths_unverified']:
        if deferred:
            return 'review_required', pair, previous_end, 0
        return 'restart_batch', pair, previous_end, 0
    if reason != 'completed':
        return 'resume_batch', pair, previous_end, 0
    for name, items in checked['histories'].items():
        if name in deferred:
            inconclusive += 1
            continue
        series = {'network_changes': False, 'automatically_approved': False, 'error_type': None,
                  'review': {'network_changes': False, 'automatically_approved': False,
                             'blocking_confirmed': False}, 'comparisons': items}
        review = assess(series, now.isoformat(), checked['spacing']) if len(items) == 3 else None
        if review and allow_inconclusive and review['state'] == 'inconclusive':
            inconclusive += 1
            continue
        if not review or not review['series_reviewable']:
            status = 'review_required'
            break
    if status == 'next_batch' and rate_limits is not None:
        rate_limits.update(deferred)
    return status, pair, previous_end, inconclusive


def sequence_progress(snapshot, selected_groups, reports, now, *, allow_inconclusive=False):
    """Match an ordered prefix of complete reports. Never infer completion from labels."""
    result = sequence_summary(normalize(snapshot), selected_groups)
    batches = result['batches']
    result['snapshot_fingerprint'] = snapshot_fingerprint(snapshot)
    completed = 0
    inconclusive = 0
    pair = previous_end = None
    status = 'next_batch' if batches else 'no_eligible_domains'
    for index, report in enumerate(reports):
        if index >= len(batches) or status != 'next_batch' or not isinstance(report, dict):
            raise ValueError('unexpected report after end of sequence')
        batch = batches[index]
        status, pair, previous_end, unclear = check_step(snapshot, batch, report, now, pair, previous_end,
                                                         allow_inconclusive=allow_inconclusive)
        inconclusive += unclear
        if status == 'next_batch':
            completed += 1
            if completed == len(batches):
                status = 'reports_complete'
    completed_rows = sum(batch['count'] for batch in batches[:completed])
    total_rows = sum(batch['count'] for batch in batches)
    result.update(sequence_state=status, completed_batches=completed,
                  completed_rows=completed_rows, total_rows=total_rows,
                  remaining_rows=total_rows - completed_rows,
                  current_batch=batches[completed] if completed < len(batches) else None,
                  interfaces=pair, actual_route_verified=False, inconclusive_rows=inconclusive)
    return result


def read_sequence_reports(paths):
    if len(paths) > 32:
        raise ValueError('at most 32 reports')
    for path in paths:
        raw = read_bounded_file(path, MAX_REPORT_BYTES, require_stable=True)
        yield json.loads(raw.decode('utf-8-sig'))


def has_rate_limit(item):
    return any(attempt.get('http_status') == 429 for obs in item['observations']
               for attempt in obs.get('attempts', []) if isinstance(attempt, dict))


def paths_unverified(item):
    """Only exempt the intentionally skipped second path after a first-path 429."""
    paths = item.get('observations', [])
    if (len(paths) == 2 and item.get('egress_distinct') is None
            and paths[0].get('egress_stable') is True and paths[0].get('error') is None
            and paths[1].get('error') == 'RateLimited' and not paths[1].get('attempts')
            and has_rate_limit(item)):
        return False
    return (
        item.get('egress_distinct') is not True or any(
            path.get('egress_stable') is not True or path.get('error') is not None
            for path in item['observations']))


def run(plan, first, second, *, seconds=1200, probe=bounded_measure,
        clock=time.monotonic, sleep=time.sleep, utcnow=lambda: datetime.now(timezone.utc),
        spacing=MIN_SPACING, pace_seconds=DEFAULT_PACE, resumed=None, stop_requested=None, progress=None, checkpoint=None,
        rate_limits=frozenset(), cancel_active=None, binding_socket=None):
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
    if resumed is not None:
        if resumed['interfaces'] != [first, second] or resumed['spacing'] != spacing:
            raise ValueError('resume requires the original interfaces and interval')
        now = utcnow()
        histories = {name: list(resumed['histories'][name]) for name in names}
        errors = dict(resumed['errors'])
        # Translate saved wall-clock times once. All subsequent waits use the monotonic clock.
        for name, items in histories.items():
            if items:
                starts[name] = start - (now - _time(items[-1]['started_at'])).total_seconds()
        next_probe = max(start, start + pace_seconds - (now - resumed['created_at']).total_seconds())
    def report(reason):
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
                            'comparisons': list(items)})
        return {'source_group': plan['group'], 'created_at': utcnow().isoformat(),
                'interfaces': [first, second], 'spacing_seconds': spacing,
                'eligible_total': plan['eligible_total'], 'not_selected': plan['not_selected'],
                'skipped_special_or_invalid': plan['skipped_special_or_invalid'],
                'window_offset': plan.get('window_offset'), 'next_offset': plan.get('next_offset'),
                'snapshot_fingerprint': plan.get('snapshot_fingerprint'),
                'reason': reason, 'results': results, 'network_changes': False,
                'automatically_approved': False, 'automatic_removal_allowed': False,
                'actual_route_verified': False, 'snapshot_freshness_verified': False,
                'note': ('Explicit active checks only. Saved group, target route, service content and history are not verified. '
                         'No route or list is changed; results require manual review.')}

    for name in names:
        if name in rate_limits:
            if histories[name]:
                raise ValueError('saved samples conflict with prior rate limit')
            errors[name] = 'DeferredRateLimit'
    reason = 'completed'
    consecutive_failures = 0
    try:
        for _round in range(3):
            probed = False
            for name in names:
                if name in errors or len(histories[name]) > _round:
                    continue
                while True:
                    if stop_requested is not None and stop_requested():
                        reason = 'interrupted'
                        break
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
                probed = True
                starts[name] = current
                try:
                    dispatched = utcnow()
                    options = dict(timeout_seconds=min(45, deadline - current))
                    if cancel_active is not None and probe is bounded_measure:
                        options['cancelled'] = cancel_active
                    if binding_socket is not None:
                        options['binding_socket'] = binding_socket
                    item = probe(name, first, second, **options)
                    if len(json.dumps(item, ensure_ascii=False).encode('utf-8')) > MAX_COMPARISON_BYTES:
                        raise ValueError('comparison exceeds local limit')
                    review = evaluate([item], spacing, utcnow().isoformat(), 86400)
                    if (review['domain'] != name or review['first_interface'] != first
                            or review['second_interface'] != second):
                        raise ValueError('comparison target changed')
                    histories[name].append(item)
                    starts[name] += min(45, max(0, (_time(item['started_at']) - dispatched).total_seconds()))
                    consecutive_failures = 0
                    if has_rate_limit(item):
                        errors[name] = 'RateLimited'
                    if paths_unverified(item):
                        reason = 'paths_unverified'
                except InterruptedError:
                    reason = 'interrupted'
                    break
                except (OSError, ValueError, TypeError, OverflowError, subprocess.TimeoutExpired) as exc:
                    errors[name] = type(exc).__name__
                    consecutive_failures += 1
                    if consecutive_failures >= MAX_CONSECUTIVE_FAILURES:
                        reason = 'probe_failures'
                if progress is not None:
                    progress(_round + 1, sum(map(len, histories.values())), len(errors), len(names))
                if reason != 'completed':
                    break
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
            if (checkpoint is not None and probed and _round < 2
                    and any(name not in errors and len(histories[name]) < 3 for name in names)):
                partial = report('interrupted')
                partial['checkpoint_round'] = _round + 1
                checkpoint(partial)
    except KeyboardInterrupt:
        # bounded_measure terminates its child before propagating interruption.
        reason = 'interrupted'
    return report(reason)


def save_report(path, data):
    checkpoint_round(data)
    output = json.dumps(data, ensure_ascii=False, separators=(',', ':')) + '\n'
    if len(output.encode('utf-8')) > MAX_REPORT_BYTES:
        raise ValueError('maintenance report exceeds local limit')
    write_private_new(path, output, sync=True)
    return hashlib.sha256(output.encode('utf-8')).hexdigest()


def pause_identity(path, parent):
    """Associate the dashboard and worker without publishing the private marker name."""
    identifier = f'{parent.st_dev}:{parent.st_ino}:{path.name}'
    return hashlib.sha256(identifier.encode('ascii')).hexdigest()


def stop_marker(path, parent_identity=None):
    """Stop when requested or when the operator's control directory is lost."""
    try:
        if parent_identity is not None and not os.path.samestat(parent_identity, path.parent.stat()):
            return True
        try:
            path.lstat()
        except FileNotFoundError:
            return not path.parent.is_dir()
    except OSError:
        return True
    return True


def print_progress(round_number, recorded, failed, count):
    try:
        print(f'Round {round_number}/3 | comparisons: {recorded} | '
              f'domains with errors: {failed}/{count}', file=sys.stderr, flush=True)
    except OSError:
        pass


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('snapshot', type=Path)
    parser.add_argument('--group', required=True, action='append', dest='groups')
    parser.add_argument('--report', action='append', type=Path, help='ordered batch report for --sequence')
    parser.add_argument('--sequence', action='store_true', help='preview batches for repeated --group values')
    parser.add_argument('--domain', action='append', dest='domains')
    parser.add_argument('--recheck', type=Path, nargs=2, metavar=('DECISIONS', 'ORIGINAL_REPORT'))
    parser.add_argument('--offset', type=int, help='start a later batch within the same saved snapshot')
    parser.add_argument('--resume-from', type=Path, help='continue the same partial batch from a saved report')
    parser.add_argument('--expect-snapshot', help='fingerprint from the prior batch, required for later offsets')
    parser.add_argument('--expect-batch', help='bind a single batch to the digest from the dashboard')
    parser.add_argument('--first-interface')
    parser.add_argument('--second-interface')
    parser.add_argument('--seconds', type=int, default=1200)
    parser.add_argument('--execute', action='store_true', help='explicitly send active network probes')
    parser.add_argument('--browser-confirm', action='store_true', help='wait for a one-time decision on the reviewed batch before probing')
    parser.add_argument('--panel-identity', nargs=2, type=int, metavar=('UID', 'GID'),
                        help='run the single-use browser prompt with separate unused non-root IDs')
    parser.add_argument('--out', type=Path, help='new local result file; required for execution')
    parser.add_argument('--stop-file', type=Path, help='pause before another comparison if this path appears')
    parser.add_argument('--checkpoints', action='store_true', help='save new .round-1.json and .round-2.json partial files alongside output')
    parser.add_argument('--progress', action='store_true', help='print aggregate counts to stderr')
    args = parser.parse_args()
    if args.recheck and (args.sequence or args.domains or args.resume_from or args.offset is not None
                         or args.execute and not args.browser_confirm):
        parser.error('recheck uses only selected notes and requires browser confirmation for execution')
    if args.panel_identity and not args.browser_confirm:
        parser.error('--panel-identity requires --browser-confirm')
    if args.browser_confirm and (not args.execute or not args.expect_batch or args.resume_from or args.domains):
        parser.error('browser confirmation requires a new whole batch with --execute and --expect-batch')
    if args.checkpoints and not args.execute:
        parser.error('--checkpoints requires --execute')
    previous_handler = signal.getsignal(signal.SIGTERM)
    def stop_on_signal(_signum, _frame):
        raise KeyboardInterrupt
    signal.signal(signal.SIGTERM, stop_on_signal)
    try:
        snapshot = load_snapshot(args.snapshot)
        if args.sequence:
            if (args.execute or args.out or args.domains or args.offset is not None or args.resume_from
                    or args.expect_snapshot or args.first_interface or args.second_interface or args.stop_file
                    or args.progress or args.expect_batch is not None):
                parser.error('sequence preview takes only snapshot and groups')
            result = sequence_progress(snapshot, args.groups, read_sequence_reports(args.report or []),
                                       datetime.now(timezone.utc))
            print(json.dumps(result, ensure_ascii=False, indent=2))
            return 0
        if args.report:
            parser.error('--report requires --sequence')
        if len(args.groups) != 1:
            parser.error('multiple groups require --sequence preview')
        args.group = args.groups[0]
        resumed = None
        if args.recheck:
            plan = recheck_plan(snapshot, args.group, *args.recheck, datetime.now(timezone.utc))
        elif args.resume_from:
            if args.domains or args.offset is not None or args.expect_snapshot:
                parser.error('--resume-from already specifies the original batch')
            raw = read_bounded_file(args.resume_from, MAX_REPORT_BYTES, require_stable=True)
            plan, resumed = resume_plan(snapshot, args.group, json.loads(raw.decode('utf-8-sig')), datetime.now(timezone.utc))
            if ((args.first_interface is not None and args.first_interface != resumed['interfaces'][0]) or
                    (args.second_interface is not None and args.second_interface != resumed['interfaces'][1])):
                parser.error('resume requires the original interface pair in its original order')
        else:
            plan = prepare(snapshot, args.group, args.domains, args.offset or 0)
        if args.expect_batch is not None and batch_digest(plan) != args.expect_batch:
            raise ValueError('selected batch differs from the preview')
        if ((args.offset and args.expect_batch is None) or args.expect_snapshot is not None) and args.expect_snapshot != plan['snapshot_fingerprint']:
            raise ValueError('later batch requires matching saved-snapshot fingerprint')
        if not args.execute:
            plan['batch_sha256'] = batch_digest(plan)
            if resumed is not None:
                plan['remaining_comparisons'] = {name: 3 - len(items) for name, items in resumed['histories'].items()
                                                 if name not in resumed['errors'] and len(items) < 3}
                plan['skipped_errors'] = sorted(resumed['errors'])
                plan['interfaces'] = resumed['interfaces']
            print(json.dumps(plan, ensure_ascii=False, indent=2))
            return 0
        if not args.out or not args.first_interface or not args.second_interface or os.path.lexists(args.out):
            raise ValueError('execution requires two interfaces and a new output file')
        parent_identity = args.stop_file.parent.stat() if args.stop_file else None
        if args.stop_file and (stop_marker(args.stop_file, parent_identity) or args.stop_file.resolve() == args.out.resolve()):
            raise ValueError('stop path must be unused and distinct from report')
        checkpoints = {}
        if args.checkpoints:
            for index in (1, 2):
                path = Path(str(args.out) + '.round-' + str(index) + '.json')
                if os.path.lexists(path) or (args.stop_file and args.stop_file.resolve() == path.resolve()):
                    raise ValueError('checkpoint paths must be unused and distinct from stop marker')
                checkpoints[index] = path

        def checkpoint(data):
            save_report(checkpoints[data['checkpoint_round']], data)

        if args.browser_confirm:
            from confirm_change import ask_batch
            validate_interfaces(args.first_interface, args.second_interface)
            if not plan['selected'] or not 60 <= args.seconds <= MAX_SECONDS:
                raise ValueError('invalid batch or duration')
            extra = {'identity': args.panel_identity} if args.panel_identity else {}
            decision = ask_batch(plan, args.first_interface, args.second_interface, args.seconds, **extra)
            if decision != 'confirm':
                print('No confirmation. No probes started.')
                return 2
            current = load_snapshot(args.snapshot)
            latest = (recheck_plan(current, args.group, *args.recheck, datetime.now(timezone.utc))
                      if args.recheck else prepare(current, args.group, offset=args.offset or 0))
            if batch_digest(latest) != args.expect_batch or os.path.lexists(args.out):
                raise ValueError('batch or output changed while waiting')
        result = run(plan, args.first_interface, args.second_interface, seconds=args.seconds,
                     spacing=resumed['spacing'] if resumed is not None else MIN_SPACING, resumed=resumed,
                     stop_requested=(lambda: stop_marker(args.stop_file, parent_identity)) if args.stop_file else None,
                     progress=print_progress if args.progress else None,
                     checkpoint=checkpoint if args.checkpoints else None)
        save_report(args.out, result)
        if result['reason'] == 'paths_unverified':
            print('Cannot verify separate stable exits. Check interfaces and restart this batch.', file=sys.stderr)
        if result['reason'] == 'probe_failures':
            print('Three consecutive checks failed to produce comparisons. Inspect DNS and connectivity.', file=sys.stderr)
        print('Local report saved; no router settings changed.' if result['reason'] == 'completed' else
              'Partial local report saved; no router settings changed.')
        return 0 if result['reason'] == 'completed' and not any(
            item['error_type'] or item['state'] == 'incomparable' for item in result['results']) else 2
    except KeyboardInterrupt:
        print('Stopped; no router settings changed. Partial results were not saved.', file=sys.stderr)
        return 130
    except (OSError, UnicodeError, ValueError, TypeError, OverflowError, RecursionError, KeyError) as exc:
        parser.exit(1, 'Maintenance scan failed: ' + type(exc).__name__ + '\n')
    finally:
        signal.signal(signal.SIGTERM, previous_handler)


if __name__ == '__main__':
    raise SystemExit(main())

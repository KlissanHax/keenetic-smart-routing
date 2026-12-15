"""Explicit repeated comparisons with bounded count and gap; never changes routes."""
import argparse
from datetime import datetime, timezone
import json
import os
import re
from pathlib import Path
import subprocess
import signal
import sys
import time

from compare_selected import validate_interfaces
from interface_compare import bounded_measure
from confirmation import _time, evaluate
from export_selection import domain_name
from private_file import write_private_new


def run(domain, first, second, gap_seconds, max_age_seconds, rounds=2, *,
        probe=bounded_measure, clock=time.monotonic, sleep=time.sleep,
        utcnow=lambda: datetime.now(timezone.utc), progress=None, context_label=None, recovery=False):
    domain = domain_name(domain)
    if context_label is not None and (not isinstance(context_label, str)
                                      or not re.fullmatch(r'[A-Za-z0-9_-]{1,32}', context_label)):
        raise ValueError('context must be a short label')
    if (not isinstance(gap_seconds, int) or isinstance(gap_seconds, bool)
            or not 60 <= gap_seconds <= 3600):
        raise ValueError('gap must be from 60 to 3600 seconds')
    if not isinstance(rounds, int) or isinstance(rounds, bool) or rounds not in (2, 3):
        raise ValueError('rounds must be 2 or 3')
    if (not isinstance(max_age_seconds, int) or isinstance(max_age_seconds, bool)
            or not gap_seconds * (rounds - 1) <= max_age_seconds <= 604800):
        raise ValueError('maximum age must cover the selected checks')
    validate_interfaces(first, second)
    history = []
    review = None
    error = None
    previous_start = None
    startup_delay = 0
    for index in range(rounds):
        last_tick = previous_start
        if previous_start is not None:
            if progress is not None:
                progress('waiting', index + 1, rounds)
            while True:
                now_tick = clock()
                if now_tick < last_tick:
                    error = 'monotonic_clock_changed'
                    review = None
                    break
                last_tick = now_tick
                remaining = previous_start + startup_delay + gap_seconds - now_tick
                if remaining <= 0:
                    break
                sleep(min(remaining, 30))
            if error:
                break
        next_start = clock()
        if last_tick is not None and next_start < last_tick:
            error = 'monotonic_clock_changed'
            review = None
            break
        previous_start = next_start
        try:
            dispatched = utcnow()
            if progress is not None:
                progress('checking', index + 1, rounds)
            item = probe(domain, first, second)
            if (not isinstance(item, dict) or item.get('domain') != domain
                    or not isinstance(item.get('observations'), list) or len(item['observations']) != 2
                    or any(not isinstance(value, dict) for value in item['observations'])
                    or [value.get('interface') for value in item['observations']] != [first, second]):
                raise ValueError('comparison target or interfaces changed')
            if history and _time(item.get('started_at')) <= _time(history[-1].get('started_at')):
                raise ValueError('comparison clock did not advance')
            history.append(item)
            review = evaluate(history, gap_seconds, utcnow().isoformat(), max_age_seconds)
            # Child startup varies. Space the actual samples, without letting
            # a clock jump or an invalid timestamp cause an unbounded wait.
            startup_delay = min(45, max(0, (_time(item['started_at']) - dispatched).total_seconds()))
        except (OSError, ValueError, TypeError, OverflowError, subprocess.TimeoutExpired) as exc:
            error = type(exc).__name__
            review = None
            break
        # A second matching failure is provisional when a third probe was requested.
        if recovery:
            from control_review import healthy_pair
            if not healthy_pair(item):
                break
            # Space both sites even when the target's response time varies.
            previous_start = clock()
            startup_delay = 0
        elif review['state'] not in ('waiting_for_spacing', 'repeated_difference_manual_review'):
            break
    return {'review': review, 'comparisons': history, 'error_type': error,
            'context_label': context_label,
            'network_changes': False, 'automatically_approved': False,
            'note': ('Explicit active HTTPS checks were requested; network requests may have occurred. Results are not proof of blocking or '
                     'target routing; no automatic route change or background scheduling was performed. '
                     'The default subprocess is stopped after 45 seconds per comparison; scheduling and '
                     'operating-system delays can still extend total time.')}


class ControlUnavailable(ValueError):
    """Reference failed or requested that checks stop."""


def run_controlled(domain, first, second, *, control, context_label, probe=bounded_measure, recovery=False,
                   utcnow=lambda: datetime.now(timezone.utc), **timing):
    """Interleave a named reference site with each failed target check."""
    from control_review import assess, healthy_pair, recovery_context

    domain, control = domain_name(domain), domain_name(control)
    if not context_label or domain.split('.')[-2:] == control.split('.')[-2:]:
        raise ValueError('use a context label and separate reference site')
    reference = dict(comparisons=[], context_label=context_label, error_type=None,
                     network_changes=False, automatically_approved=False)
    observed = []

    def paired(name, one, two):
        item = probe(name, one, two)
        single = evaluate([item], 300, utcnow().isoformat(), 3600)
        if (single['domain'], single['first_interface'], single['second_interface']) != (name, one, two):
            raise ValueError('unexpected target')
        observed.append(item)
        should_check = healthy_pair(item) if recovery else single['state'] == 'waiting_for_spacing'
        if not should_check:
            return item
        other = probe(control, one, two)
        report = evaluate([other], 300, utcnow().isoformat(), 3600)
        if (report['domain'], report['first_interface'], report['second_interface']) != (control, one, two):
            raise ValueError('unexpected reference')
        reference['comparisons'].append(other)
        if report['state'] != 'first_interface_root_responded_latest':
            raise ControlUnavailable()
        row = report['evidence'][0]
        if (row['first_outcome'] != 'root_2xx' or row['egress_distinct'] is not True
                or not row['second_statuses'] or any(not 200 <= code < 300 for code in row['second_statuses'])):
            raise ControlUnavailable()
        return item

    result = run(domain, first, second, 300, 3600, 3, context_label=context_label,
                 probe=paired, utcnow=utcnow, recovery=recovery, **timing)
    if recovery:
        result['purpose'] = 'recovery'
        result['control_series'] = reference
    if result['error_type'] is None and reference['comparisons']:
        try:
            result['control_review'] = (recovery_context(result, utcnow().isoformat()) if recovery else
                                        assess(result, [reference], utcnow().isoformat()))
        except (ValueError, TypeError, OverflowError):
            result['error_type'] = 'incompatible_control'
    if result['error_type'] is not None:
        result['review'] = None
        # A failed reference can interrupt paired() before run() gets its target.
        # Retain the observation for diagnosis, never as a complete review.
        result['comparisons'] = observed
        reference['error_type'] = result['error_type']
    result['control_series'] = reference
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('domain')
    parser.add_argument('first_interface')
    parser.add_argument('second_interface')
    parser.add_argument('--persistence', action='store_true', help='three checks five minutes apart with a one-hour history limit')
    parser.add_argument('--gap-seconds', type=int)
    parser.add_argument('--max-age-seconds', type=int)
    parser.add_argument('--rounds', type=int, choices=(2, 3))
    parser.add_argument('--out', type=Path, help='optional new local report, never overwritten')
    parser.add_argument('--context', help='optional local network label, not a verified identity')
    parser.add_argument('--control', help='also check this reference site after each suspected failure')
    parser.add_argument('--recovery', action='store_true', help='check repeated success before manual cleanup')
    parser.add_argument('--browser-confirm', action='store_true', help='require one-time confirmation of paired checks')
    parser.add_argument('--panel-identity', nargs=2, type=int, metavar=('UID', 'GID'))
    args = parser.parse_args()
    if args.recovery and not (args.control and args.out):
        parser.error('recovery requires a reference and a new output file')
    if args.panel_identity and not args.browser_confirm:
        parser.error('panel identity requires browser confirmation')
    if args.browser_confirm and not (args.control and args.out):
        parser.error('browser confirmation requires a reference and a new output file')
    if args.control is not None and not (args.persistence and args.context):
        parser.error('--control requires --persistence and --context')
    if args.persistence:
        if any(value is not None for value in (args.gap_seconds, args.max_age_seconds, args.rounds)):
            parser.error('choose --persistence or explicit timing, not both')
        args.gap_seconds, args.max_age_seconds, args.rounds = 300, 3600, 3
    elif args.gap_seconds is None or args.max_age_seconds is None:
        parser.error('explicit timing or --persistence is required')
    elif args.rounds is None:
        args.rounds = 2
    previous_handler = signal.getsignal(signal.SIGTERM)
    def stop_on_signal(_signum, _frame):
        raise KeyboardInterrupt
    signal.signal(signal.SIGTERM, stop_on_signal)
    try:
        if args.out is not None and os.path.lexists(args.out):
            raise FileExistsError('output already exists')
        if args.browser_confirm:
            from confirm_change import ask_domain
            args.domain, args.control = domain_name(args.domain), domain_name(args.control)
            if (args.domain.split('.')[-2:] == args.control.split('.')[-2:]
                    or not re.fullmatch(r'[A-Za-z0-9_-]{1,32}', args.context)):
                raise ValueError('invalid context or control')
            validate_interfaces(args.first_interface, args.second_interface)
            choice = ask_domain(args.domain, args.control, args.first_interface, args.second_interface,
                                identity=args.panel_identity)
            if choice != 'confirm':
                print('Not confirmed. No requests sent.', file=sys.stderr)
                return 2
            if os.path.lexists(args.out):
                raise FileExistsError('output appeared during approval')
        print('Active HTTPS checks requested. Press Ctrl+C to stop; no routes will be changed.',
              file=sys.stderr, flush=True)
        def progress(stage, index, total):
            message = ('Waiting before comparison %d/%d.' if stage == 'waiting' else 'Running comparison %d/%d.')
            try:
                print(message % (index, total), file=sys.stderr, flush=True)
            except OSError:
                pass
        if args.control is not None:
            result = run_controlled(args.domain, args.first_interface, args.second_interface,
                                    control=args.control, context_label=args.context, progress=progress,
                                    recovery=args.recovery)
        else:
            result = run(args.domain, args.first_interface, args.second_interface,
                         args.gap_seconds, args.max_age_seconds, args.rounds, progress=progress,
                         context_label=args.context)
        output = json.dumps(result, ensure_ascii=False, indent=2) + '\n'
        if args.out is None:
            print(output, end='')
        else:
            write_private_new(args.out, output)
            print('Local series saved; no routing settings changed.')
            if args.recovery:
                from static_report import persistence_message
                state = result.get('control_review', {}).get('state', 'recovery_incomplete')
                print(persistence_message({'control_state': state}))
        return 0 if result['error_type'] is None and result['review'] is not None else 2
    except KeyboardInterrupt:
        print('Confirmation stopped; no route settings changed.', file=sys.stderr, flush=True)
        return 130
    except (OSError, ValueError, TypeError, OverflowError) as exc:
        parser.exit(1, 'Confirmation run failed: ' + type(exc).__name__ + '\n')
    finally:
        signal.signal(signal.SIGTERM, previous_handler)


if __name__ == '__main__':
    raise SystemExit(main())

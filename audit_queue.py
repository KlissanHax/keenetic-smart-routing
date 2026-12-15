"""Preview a fixed list audit, or explicitly run one serial pass. No configuration writes."""
import argparse
from dataclasses import asdict
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import shutil
import signal
import sys
import tempfile

from audit_schedule import Schedule, dispatch, save_state
from audit_report import export
from compare_selected import validate_interfaces
from inventory_diff import load_snapshot, snapshot_fingerprint
from maintenance_scan import (prepare, print_progress, run, save_report, sequence_progress,
                              stop_marker, check_step, MAX_REPORT_BYTES)


def notice(result):
    reasons = {'reports_complete': 'Проверка завершена.', 'stopped': 'Проверка остановлена.',
               'interrupted': 'Проверка прервана.', 'time_limit': 'Закончилось время проверки.',
               'paths_unverified': 'Не удалось различить прямое подключение и VPN.',
               'review_required': 'Часть результатов требует внимания.',
               'probe_failures': 'Несколько проверок подряд не удались.',
               'clock_changed': 'Системное время изменилось.'}
    return (reasons.get(result['outcome'], 'Проверка не завершена.') +
            f" В полностью проверенных частях списка {result['completed_rows']} из {result['rows']} записей. "
            f" Неоднозначных результатов в проверенных сериях — {result.get('inconclusive_rows', 0)}. "
            "Список VPN не изменён.")


def plan_job(snapshot, groups, first, second, schedule, manual, now):
    state = sequence_progress(snapshot, groups, [], now)
    if not 1 <= len(state['batches']) <= 32 or len(groups) > 32:
        raise ValueError('select one to 32 non-empty batches')
    if not first or not second or first == second:
        raise ValueError('choose two different interfaces')
    job = dict(snapshot=state['snapshot_fingerprint'], groups=groups, interfaces=[first, second],
               schedule=asdict(schedule), manual=manual, version=1)
    digest = hashlib.sha256(json.dumps(job, sort_keys=True).encode()).hexdigest()
    return dict(job=job, digest=digest, batches=state['batches'], rows=state['total_rows'],
                ideal_full_pass_seconds=state['ideal_full_pass_seconds'],
                maximum_comparisons=state['maximum_comparisons'], network_changes=False)


def execute(source, directory, groups, first, second, schedule, *, manual=False,
            expected=None, clock=lambda: datetime.now(timezone.utc), worker=run,
            browser_confirm=False, identity=None, stop_file=None, cancelled=None):
    snapshot = load_snapshot(source)
    result = plan_job(snapshot, groups, first, second, schedule, manual, clock())
    result.update(started=False, completed_rows=0, action='preview')
    if stop_file is not None:
        if (not manual or not stop_file.is_absolute()
                or not re.fullmatch(r'pause-[0-9a-f]{32}', stop_file.name)):
            raise ValueError('use a dedicated manual pause path')
        pause_parent = stop_file.parent.stat()
    if identity is not None and not browser_confirm:
        raise ValueError('identity requires browser confirmation')
    if browser_confirm and (not manual or expected is None):
        raise ValueError('browser confirmation requires a pinned manual plan')
    if expected is None:
        return result
    if expected != result['digest']:
        raise ValueError('plan has changed')
    if source.resolve() in {(directory / name).resolve() for name in
                            ('queue-status.json', 'last-slot.utc', 'audit.lock', 'schedule.lock')}:
        raise ValueError('input collides with reserved state file')
    if not manual and schedule.frequency == 'off':
        raise ValueError('no schedule selected')
    if browser_confirm:
        from confirm_change import require_operator, prompt
        require_operator(identity)
        validate_interfaces(first, second)
        choice = prompt(dict(kind='queue', groups=groups, first=first, second=second,
                             rows=result['rows'], batches=len(result['batches']),
                             digest=result['digest']), identity=identity)
        if choice != 'confirm':
            result.update(action='not_confirmed')
            return result
    directory_identity = directory.stat()
    marker = directory / 'STOP'

    def stopping():
        return (cancelled is not None and cancelled()) or stop_marker(marker, directory_identity) or (
            stop_file is not None and stop_marker(stop_file, pause_parent))

    def publish(state, batch):
        data = dict(version=1, snapshot=result['job']['snapshot'], digest=result['digest'],
                    updated=clock().isoformat(), state=state, batch=batch, total=len(result['batches']),
                    completed=result['completed_rows'], rows=result['rows'],
                    summary=result.get('summary_available', False))
        save_state(directory / 'queue-status.json', json.dumps(data, ensure_ascii=True))

    def task():
        result['position'] = 0
        try:
            process()
        except (Exception, KeyboardInterrupt):
            publish('failed', result['position'])
            raise
        publish(result['outcome'], result['position'])

    def process():
        validate_interfaces(first, second)
        if stopping():
            result.update(outcome='stopped')
            return
        if sum(1 for _ in directory.glob('audit-*/')) >= 32:
            result.update(outcome='archive_full')
            return
        reports = []
        digests = []
        previous_end = None
        output = Path(tempfile.mkdtemp(dir=directory, prefix='audit-'))
        result.update(folder=output.name, outcome='stopped')
        for index, batch in enumerate(result['batches'], 1):
            if stopping():
                break
            if shutil.disk_usage(directory).free < MAX_REPORT_BYTES + 8 * 1024 * 1024:
                result['outcome'] = 'low_disk_space'
                break
            if snapshot_fingerprint(load_snapshot(source)) != result['job']['snapshot']:
                result['outcome'] = 'snapshot_changed'
                return
            plan = prepare(snapshot, batch['group'], offset=batch['offset'])
            result['position'] = index
            publish('checking', index)
            report = worker(plan, first, second, stop_requested=stopping,
                            progress=print_progress)
            path = output / f'batch-{index:02}.json'
            digests.append(save_report(path, report))
            reports.append(path)
            if report['reason'] != 'completed':
                result['outcome'] = report['reason']
                break
            status, _, previous_end, unclear = check_step(
                snapshot, batch, report, clock(), [first, second], previous_end, allow_inconclusive=True)
            result['inconclusive_rows'] = result.get('inconclusive_rows', 0) + unclear
            if status != 'next_batch':
                result['outcome'] = status
                break
            result['completed_rows'] += batch['count']
        else:
            result['outcome'] = 'reports_complete'
        if reports:
            if snapshot_fingerprint(load_snapshot(source)) != result['job']['snapshot']:
                result['outcome'] = 'snapshot_changed'
                return
            export(source, reports, output / 'report.html', clock(), queue_notice=notice(result),
                   expected_hashes=digests)
            result['summary_available'] = True

    result.update(dispatch(schedule, directory, task, manual=manual, clock=clock))
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('snapshot', type=Path)
    parser.add_argument('directory', type=Path)
    parser.add_argument('first')
    parser.add_argument('second')
    parser.add_argument('groups', nargs='+')
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--now', action='store_true')
    mode.add_argument('--frequency', choices=['daily', 'weekly', 'monthly'])
    parser.add_argument('--zone', default='UTC')
    parser.add_argument('--at', default='03:00')
    parser.add_argument('--day', type=int)
    parser.add_argument('--run-plan')
    parser.add_argument('--browser-confirm', action='store_true')
    parser.add_argument('--stop-file', type=Path, help='optional absolute dashboard pause path for --now')
    parser.add_argument('--panel-identity', nargs=2, type=int, metavar=('UID', 'GID'))
    args = parser.parse_args()
    cancelled = False

    def request_stop(_signal, _frame):
        nonlocal cancelled
        cancelled = True

    previous = signal.signal(signal.SIGTERM, request_stop)
    try:
        schedule = Schedule(args.frequency or 'off', args.at, args.zone, args.day)
        result = execute(args.snapshot, args.directory, args.groups, args.first, args.second,
                         schedule, manual=args.now, expected=args.run_plan,
                         browser_confirm=args.browser_confirm, identity=args.panel_identity,
                         stop_file=args.stop_file, cancelled=lambda: cancelled)
    except KeyboardInterrupt:
        print('Audit interrupted. Check saved reports before restarting.', file=sys.stderr)
        return 130
    except (ValueError, OSError, TypeError, RecursionError, RuntimeError) as exc:
        parser.error('audit unavailable; check plan, input files, interfaces and private directory (' +
                     type(exc).__name__ + ')')
    finally:
        signal.signal(signal.SIGTERM, previous)
    print(json.dumps(result, ensure_ascii=True, indent=2))
    if result['action'] == 'not_confirmed':
        return 2
    return 1 if result['started'] and result['outcome'] != 'reports_complete' else 0


if __name__ == '__main__':
    raise SystemExit(main())

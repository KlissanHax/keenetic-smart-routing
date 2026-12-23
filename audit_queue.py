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
from domain_policy import read_protected
from compare_selected import validate_interfaces
from confirmation import _time
from inventory_diff import load_snapshot, snapshot_fingerprint, read_bounded_file
from manual_apply import unique_fields
from private_file import write_private_new
from maintenance_scan import (prepare, print_progress, run, save_report, sequence_progress,
                              stop_marker, check_step, MAX_REPORT_BYTES, resume_plan, checkpoint_round, pause_identity,
                              has_rate_limit)


def scope(job):
    return {key: job[key] for key in ('version', 'snapshot', 'groups', 'interfaces')}


def scope_key(job):
    """Keep the same list and interface identity across manual, timed and resumed runs."""
    return hashlib.sha256(json.dumps(scope(job), sort_keys=True).encode()).hexdigest()


def protection_digest(protected):
    return hashlib.sha256(json.dumps(sorted(protected), ensure_ascii=True).encode()).hexdigest()


def resume_digest(digest, folder, revision):
    return hashlib.sha256(f'{digest}:{folder}:{revision}'.encode()).hexdigest()


def saved_part(folder, index, digest):
    raw = read_bounded_file(folder / f'batch-{index:02}.json', MAX_REPORT_BYTES, require_stable=True)
    if hashlib.sha256(raw).hexdigest() != digest:
        raise ValueError('saved part changed')
    return raw


def audit_archive_full(directory):
    return any(index >= 32 for index, _ in enumerate(directory.glob('audit-*/'), 1))


def restore(folder, snapshot, result, now, *, summary_only=False, rate_limits=None, selections=None):
    if folder.is_symlink() or not folder.is_dir():
        raise ValueError('invalid prior folder')
    raw = read_bounded_file(folder / 'progress.json', 65536, require_stable=True)
    data = json.loads(raw.decode('ascii'), object_pairs_hook=unique_fields)
    if (not isinstance(data, dict) or data.get('scope') != scope(result['job'])
            or not isinstance(data.get('parts'), list)
            or not 1 <= len(data['parts']) <= len(result['batches'])):
        raise ValueError('incompatible saved queue')
    parts = data['parts']
    active = data.get('round')
    if 'round' in data and (type(active) is not int or active not in (1, 2) or summary_only):
        raise ValueError('invalid or incomplete round')
    final_count = len(parts) - int(active is not None)
    if {p.name for p in folder.glob('batch-*.json')} != {f'batch-{i:02}.json' for i in range(1, final_count+1)}:
        raise ValueError('incomplete saved queue')
    pair = result['job']['interfaces']
    end = partial = None
    restart = None
    done = unclear = 0
    if rate_limits is None:
        rate_limits = set()
    recorded = 0
    for index, digest in enumerate(parts, 1):
        if index > final_count:
            sample = read_bounded_file(folder / f'round-{index:02}-{active}.json', MAX_REPORT_BYTES, require_stable=True)
            if hashlib.sha256(sample).hexdigest() != digest:
                raise ValueError('saved round changed')
            report = json.loads(sample.decode('utf8'), object_pairs_hook=unique_fields)
            if not isinstance(report, dict) or checkpoint_round(report) != active:
                raise ValueError('round marker mismatch')
        else:
            report = json.loads(saved_part(folder, index, digest).decode('utf8'), object_pairs_hook=unique_fields)
        batch = result['batches'][index-1]
        if not isinstance(report, dict):
            raise ValueError('invalid part')
        status, _, end, count = check_step(snapshot, batch, report, now, pair, end, allow_inconclusive=True,
                                           rate_limits=rate_limits)
        if status == 'resume_batch' and index == len(parts):
            _, partial = resume_plan(snapshot, batch['group'], report, now)
        elif (status == 'restart_batch' and index == len(parts)
              and report['reason'] == 'paths_unverified' and not summary_only):
            # Never mix observations made before a path failure with a fresh round.
            restart = index
        elif status == 'next_batch':
            done += batch['count']
            if selections is not None:
                selections.append({row['domain'] for row in report['results']})
            recorded += sum(len(row['comparisons']) for row in report['results'])
            unclear += count
        else:
            raise ValueError('saved queue needs manual review')
    if summary_only and done != result['rows']:
        raise ValueError('only a complete queue can be rebuilt')
    if not summary_only and done == result['rows']:
        raise ValueError('queue already completed')
    complete = parts[:-1] if partial is not None or restart else parts
    result['recorded_in_complete_parts'] = recorded
    result['rate_limited_domains'] = len(rate_limits)
    revision = hashlib.sha256(raw).hexdigest()
    if restart:
        revision += ':restart:' + str(restart)
    return complete, partial, done, unclear, revision, restart


def notice(result):
    reasons = {'reports_complete': 'Проверка завершена.', 'stopped': 'Проверка остановлена.',
               'interrupted': 'Проверка прервана.', 'time_limit': 'Закончилось время проверки.',
               'paths_unverified': 'Не удалось различить прямое подключение и VPN.',
               'review_required': 'Часть результатов требует внимания.',
               'probe_failures': 'Несколько проверок подряд не удались.',
               'clock_changed': 'Системное время изменилось.'}
    return (reasons.get(result['outcome'], 'Проверка не завершена.') +
            f" В завершённых частях списка {result['completed_rows']} из {result['rows']} записей. "
            f" В этих частях ограничили частоту запросов — {result.get('rate_limited_domains', 0)} разных доменов. "
            f" Неоднозначных результатов в проверенных сериях — {result.get('inconclusive_rows', 0)}. "
            "Список VPN не изменён.")


def load_calendar(path):
    data = json.loads(read_bounded_file(path, 2048, require_stable=True).decode('utf-8-sig'),
                      object_pairs_hook=unique_fields)
    if (not isinstance(data, dict) or set(data) != {'version', 'schedule'}
            or type(data['version']) is not int or data['version'] != 1
            or not isinstance(data['schedule'], dict)
            or set(data['schedule']) != {'frequency', 'at', 'zone', 'day'}):
        raise ValueError('invalid schedule file')
    return Schedule(**data['schedule'])


def plan_job(snapshot, groups, first, second, schedule, manual, now):
    state = sequence_progress(snapshot, groups, [], now)
    if not 1 <= len(state['batches']) <= 32 or len(groups) > 32:
        raise ValueError('select one to 32 non-empty batches')
    if not first or not second or first == second:
        raise ValueError('choose two different interfaces')
    job = dict(snapshot=state['snapshot_fingerprint'], groups=groups, interfaces=[first, second],
               schedule=asdict(schedule), manual=manual, version=1)
    digest = hashlib.sha256(json.dumps(job, sort_keys=True).encode()).hexdigest()
    next_slot = None if manual else schedule.next_after(now)
    return dict(job=job, next_planned_local=next_slot.isoformat() if next_slot else None, digest=digest, batches=state['batches'], rows=state['total_rows'],
                ideal_full_pass_seconds=state['ideal_full_pass_seconds'],
                maximum_comparisons=state['maximum_comparisons'], network_changes=False)


def execute(source, directory, groups, first, second, schedule, *, manual=False,
            expected=None, clock=lambda: datetime.now(timezone.utc), worker=run,
            browser_confirm=False, identity=None, stop_file=None, cancelled=None, resume=None, protect_file=None,
            save_rounds=False, cancel_active=None, binding_socket=None):
    snapshot = load_snapshot(source)
    result = plan_job(snapshot, groups, first, second, schedule, manual, clock())
    protected = read_protected(protect_file)
    result.update(started=False, completed_rows=0, action='preview', protected_count=len(protected))
    if save_rounds:
        result['save_rounds'] = True
        result['digest'] = hashlib.sha256((result['digest'] + ':save-rounds').encode()).hexdigest()
    if protected:
        binding = json.dumps(sorted(protected), ensure_ascii=True)
        result['digest'] = hashlib.sha256((result['digest'] + ':protected:' + binding).encode()).hexdigest()
    if resume is not None:
        if not manual or not re.fullmatch(r'audit-[a-zA-Z0-9_-]{1,64}', resume):
            raise ValueError('resume requires a manual run and a local audit folder name')
        prior = directory / resume
        parts, partial, done, _, revision, restart = restore(prior, snapshot, result, clock())
        if restart:
            result['restart_batch'] = restart
        result.update(resume=resume, reuse_rows=done, reuse_batches=len(parts),
                      reuse_samples=sum(map(len, partial['histories'].values())) if partial else 0)
        result['digest'] = resume_digest(result['digest'], resume, revision)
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
        view = dict(kind='queue', groups=groups, first=first, second=second,
                    rows=result['rows'], batches=len(result['batches']), digest=result['digest'])
        if resume is not None:
            view['reused'] = result['recorded_in_complete_parts'] + result['reuse_samples']
            if restart:
                view['restart'] = restart
        if save_rounds:
            view['save_rounds'] = True
        choice = prompt(view, identity=identity)
        if choice != 'confirm':
            result.update(action='not_confirmed')
            return result
    directory_identity = directory.stat()
    marker = directory / 'STOP'

    def stopping():
        return (cancelled is not None and cancelled()) or stop_marker(marker, directory_identity) or (
            stop_file is not None and stop_marker(stop_file, pause_parent))

    started_at = None
    scope_id = scope_key(result['job'])

    def publish(state, batch, sample=None):
        data = dict(version=1, snapshot=result['job']['snapshot'], digest=result['digest'],
                    updated=clock().isoformat(), state=state, batch=batch, total=len(result['batches']),
                    completed=result['completed_rows'], rows=result['rows'],
                    summary=result.get('summary_available', False),
                    started=started_at, mode='manual' if manual else 'scheduled', scope=scope_id)
        if sample is not None:
            data['sample'] = sample
        if 'folder' in result:
            data['folder'] = result['folder']
            if result.get('rate_limited_domains'):
                data['limited'] = result['rate_limited_domains']
            if state == 'paths_unverified' and result.get('cooldown_required'):
                data['cooldown_required'] = True
            if stop_file is not None and state == 'checking':
                data['pause_id'] = pause_identity(stop_file, pause_parent)
            data['checkpoint'] = result.get('checkpoint', False)
            if 'saved_round' in result:
                data['saved_round'] = result['saved_round']
            if state == 'reports_complete':
                data['manifest'] = result['manifest']
        save_state(directory / 'queue-status.json', json.dumps(data, ensure_ascii=True, separators=(',', ':')))

    def task():
        nonlocal started_at
        started_at = clock().isoformat()
        result['position'] = 0
        try:
            process()
        except (Exception, KeyboardInterrupt):
            publish('failed', result['position'])
            raise
        if result['outcome'] != 'archive_full':
            publish(result['outcome'], result['position'])

    def process():
        validate_interfaces(first, second)
        if stopping():
            result.update(outcome='stopped')
            return
        if read_protected(protect_file) != protected:
            raise ValueError('protected domains changed')
        if audit_archive_full(directory):
            result.update(outcome='archive_full')
            return
        reports = []
        digests = []
        previous_end = None
        partial = None
        rate_limits = set()
        if resume is not None:
            parts, partial, done, unclear, current, _ = restore(prior, snapshot, result, clock(), rate_limits=rate_limits)
            if current != revision or snapshot_fingerprint(load_snapshot(source)) != result['job']['snapshot']:
                raise ValueError('resume inputs changed during confirmation')
            result.update(completed_rows=done, inconclusive_rows=unclear)
        output = Path(tempfile.mkdtemp(dir=directory, prefix='audit-'))
        result.update(folder=output.name, outcome='stopped')
        def remember(active=None, digest=None):
            data = dict(scope=scope(result['job']), parts=digests, protection=protection_digest(protected))
            if active is not None:
                data.update(round=active, parts=digests + [digest])
            text = json.dumps(data)
            save_state(output / 'progress.json', text)
            result['manifest'] = hashlib.sha256(text.encode('ascii')).hexdigest()
            result['checkpoint'] = True
        if resume is not None:
            def pause_copy():
                # The original includes the unfinished batch. Drop only the
                # copies created here, before publishing a new checkpoint.
                for copied in reports:
                    copied.unlink()
                output.rmdir()
                result.update(folder=resume, checkpoint=True, manifest=revision, position=len(parts))

            for index, digest in enumerate(parts, 1):
                if stopping():
                    pause_copy()
                    return
                if shutil.disk_usage(directory).free < MAX_REPORT_BYTES + 8 * 1024 * 1024:
                    result['outcome'] = 'low_disk_space'
                    return
                raw = saved_part(prior, index, digest)
                path = output / f'batch-{index:02}.json'
                write_private_new(path, raw.decode('utf8'), sync=True)
                previous_end = _time(json.loads(raw)['created_at'])
                reports.append(path)
                digests.append(digest)
        for index, batch in enumerate(result['batches'], 1):
            if index <= len(reports):
                continue
            if stopping():
                if resume is not None and not result['position']:
                    pause_copy()
                    return
                break
            if resume is not None and not result['position'] and digests:
                remember()
            if shutil.disk_usage(directory).free < MAX_REPORT_BYTES + 8 * 1024 * 1024:
                result['outcome'] = 'low_disk_space'
                break
            if snapshot_fingerprint(load_snapshot(source)) != result['job']['snapshot']:
                result['outcome'] = 'snapshot_changed'
                return
            plan = prepare(snapshot, batch['group'], offset=batch['offset'])
            result['position'] = index
            publish('checking', index)
            last_sample = None
            last_update = None

            def progress(round_number, recorded, failed, count):
                nonlocal last_sample, last_update
                print_progress(round_number, recorded, failed, count)
                now = clock()
                # Bound writes on flash storage. Do not copy domain names into the status file.
                if (last_sample is None or round_number != last_sample['round']
                        or (now - last_update).total_seconds() >= 60):
                    last_sample = dict(round=round_number, recorded=recorded, failed=failed, count=count)
                    last_update = now
                    publish('checking', index, last_sample)
            options = dict(resumed=partial, spacing=partial['spacing']) if partial else {}
            if rate_limits:
                options['rate_limits'] = frozenset(rate_limits)
            if cancel_active is not None:
                options['cancel_active'] = cancel_active
            if binding_socket is not None:
                options['binding_socket'] = binding_socket
            saved_rounds = []
            def finish_round(data):
                number = data['checkpoint_round']
                if stopping():
                    return
                if (save_rounds and checkpoint_round(data)
                        and shutil.disk_usage(directory).free >= 2 * MAX_REPORT_BYTES + 8 * 1024 * 1024):
                    target = output / f'round-{index:02}-{number}.json'
                    remember(number, save_report(target, data))
                    saved_rounds.append(target)
                    result['saved_round'] = number
                rows = data['results']
                publish('checking', index, dict(round=number, count=len(rows), between=True,
                        recorded=sum(len(row['comparisons']) for row in rows),
                        failed=sum(row['error_type'] is not None for row in rows)))

            report = worker(plan, first, second, stop_requested=stopping,
                            progress=progress, checkpoint=finish_round, **options)
            partial = None
            path = output / f'batch-{index:02}.json'
            digests.append(save_report(path, report))
            reports.append(path)
            remember()
            result.pop('saved_round', None)
            for target in saved_rounds:
                target.unlink(missing_ok=True)
            if report['reason'] != 'completed':
                result['outcome'] = report['reason']
                if result['outcome'] == 'paths_unverified' and any(
                        row.get('error_type') == 'DeferredRateLimit' or any(
                            has_rate_limit(item) for item in row['comparisons']) for row in report['results']):
                    result['cooldown_required'] = True
                break
            status, _, previous_end, unclear = check_step(
                snapshot, batch, report, clock(), [first, second], previous_end, allow_inconclusive=True,
                rate_limits=rate_limits)
            result['rate_limited_domains'] = len(rate_limits)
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
            if read_protected(protect_file) != protected:
                result['outcome'] = 'protection_changed'
                return
            export(source, reports, output / 'report.html', clock(), queue_notice=notice(result),
                   expected_hashes=digests, protected=protected)
            result['summary_available'] = True

    result.update(dispatch(schedule, directory, task, manual=manual, clock=clock))
    return result


def published_summary(source, status_path, now, *, expected, protect_file=None, part=None, expected_scope=None):
    """Rebuild only the current completed queue. Never serve a saved HTML file."""
    from audit_report import collect, render_report
    status_raw = read_bounded_file(status_path, 1024, require_stable=True)
    if hashlib.sha256(status_raw).hexdigest() != expected:
        raise ValueError('queue status changed')
    status = json.loads(status_raw.decode('ascii'), object_pairs_hook=unique_fields)
    if (not isinstance(status, dict) or type(status['version']) is not int or status['version'] != 1
            or status['state'] != 'reports_complete' or status['summary'] is not True
            or status['checkpoint'] is not True or not re.fullmatch(r'audit-[a-zA-Z0-9_-]{1,64}', status['folder'])
            or not re.fullmatch('[a-f0-9]{64}', status['digest'])
            or any(type(status[key]) is not int for key in ('rows', 'total', 'completed', 'batch'))
            or not 0 <= (now - _time(status['updated'])).total_seconds() <= 86400):
        raise ValueError('no completed queue')
    folder = status_path.parent / status['folder']
    if folder.is_symlink() or not folder.is_dir() or folder.resolve().parent != status_path.parent.resolve():
        raise ValueError('invalid queue directory')
    raw = read_bounded_file(folder / 'progress.json', 65536, require_stable=True)
    if hashlib.sha256(raw).hexdigest() != status['manifest']:
        raise ValueError('queue manifest changed')
    data = json.loads(raw.decode('ascii'), object_pairs_hook=unique_fields)
    protected = read_protected(protect_file)
    if not isinstance(data, dict) or data['protection'] != protection_digest(protected):
        raise ValueError('protection mismatch')
    job = data['scope']
    snapshot = load_snapshot(source)
    if (not isinstance(job, dict) or not isinstance(job['groups'], list)
            or not isinstance(job['interfaces'], list) or len(job['interfaces']) != 2
            or not all(isinstance(s, str) for s in job['groups'] + job['interfaces'])):
        raise ValueError('invalid saved scope')
    result = plan_job(snapshot, job['groups'], *job['interfaces'], Schedule('off'), True, now)
    if (expected_scope is not None and status.get('scope') != expected_scope
            or 'scope' in status and status['scope'] != scope_key(result['job'])):
        raise ValueError('report lists or interfaces do not match')
    if (status['snapshot'] != result['job']['snapshot'] or status['rows'] != result['rows']
            or status['completed'] != result['rows'] or status['total'] != len(result['batches'])
            or status['batch'] != status['total']):
        raise ValueError('saved totals mismatch')
    selections = [] if part is not None else None
    hashes, _, done, unclear, revision, _ = restore(folder, snapshot, result, now, summary_only=True,
                                                   selections=selections)
    if revision != status['manifest']:
        raise ValueError('queue manifest changed')
    result.update(completed_rows=done, inconclusive_rows=unclear, outcome='reports_complete')
    paths = [folder / f'batch-{i:02}.json' for i in range(1, len(hashes)+1)]
    if part is None:
        page = render_report(source, paths, now, queue_notice=notice(result),
                             expected_hashes=hashes, protected=protected)
    else:
        if type(part) is not int or not 1 <= part <= len(paths):
            raise ValueError('invalid report part')
        # restore validated the complete sequence. Recompute detailed guidance only
        # for the chosen part and any part that can disagree about its domains.
        selected = selections[part-1]
        relevant = [i for i, names in enumerate(selections) if not selected.isdisjoint(names)]
        batches, _, _, coverage = collect(source, [paths[i] for i in relevant], now,
                                          expected_hashes=[hashes[i] for i in relevant])
        for i, digest in enumerate(hashes):
            if i not in relevant:
                saved_part(folder, i+1, digest)
        batch = batches[relevant.index(part-1)]
        batch['original_report'] = folder.name + '/' + paths[part-1].name
        page = batch, coverage, hashes[part-1], len(paths), protected
    if (status_raw != read_bounded_file(status_path, 1024, require_stable=True)
            or raw != read_bounded_file(folder / 'progress.json', 65536, require_stable=True)
            or protected != read_protected(protect_file)
            or snapshot_fingerprint(load_snapshot(source)) != status['snapshot']):
        raise ValueError('queue changed while rendering')
    return page


def rebuild_summary(source, directory, groups, first, second, folder_name, output, now, protect_file=None):
    """Reconstruct a finished queue locally without dispatch, probes or status changes."""
    if output.suffix.lower() != '.html':
        raise ValueError('use a new HTML filename')
    if not re.fullmatch(r'audit-[a-zA-Z0-9_-]{1,64}', folder_name):
        raise ValueError('choose a local audit directory')
    folder = directory / folder_name
    snapshot = load_snapshot(source)
    result = plan_job(snapshot, groups, first, second, Schedule('off'), True, now)
    protected = read_protected(protect_file)
    hashes, _, done, unclear, revision, _ = restore(folder, snapshot, result, now, summary_only=True)
    result.update(completed_rows=done, inconclusive_rows=unclear, outcome='reports_complete')
    reports = [folder / f'batch-{index:02}.json' for index in range(1, len(hashes) + 1)]
    if (hashlib.sha256(read_bounded_file(folder / 'progress.json', 65536, require_stable=True)).hexdigest() != revision
            or read_protected(protect_file) != protected
            or snapshot_fingerprint(load_snapshot(source)) != result['job']['snapshot']):
        raise ValueError('summary inputs changed')
    message = 'Сводка восстановлена по сохранённым данным без новых сетевых запросов. '
    if not protected:
        message += 'Личная защита не подключена. '
    export(source, reports, output, now, queue_notice=message + notice(result),
           expected_hashes=hashes, protected=protected)
    return dict(action='summary_rebuilt', started=False, completed_rows=done,
                protected_count=len(protected), network_changes=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('snapshot', type=Path)
    parser.add_argument('directory', type=Path)
    parser.add_argument('first')
    parser.add_argument('second')
    parser.add_argument('groups', nargs='+')
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--now', action='store_true')
    mode.add_argument('--rebuild-summary', metavar='FOLDER', help='rebuild a completed report offline')
    parser.add_argument('--out', type=Path, help='new HTML file for --rebuild-summary')
    mode.add_argument('--frequency', choices=['daily', 'weekly', 'monthly'])
    mode.add_argument('--schedule-file', type=Path)
    parser.add_argument('--zone')
    parser.add_argument('--at')
    parser.add_argument('--day', type=int)
    parser.add_argument('--protect-file', type=Path, help='mark protected domains in the summary')
    parser.add_argument('--run-plan')
    parser.add_argument('--save-rounds', action='store_true', help='checkpoint each completed round for recovery')
    parser.add_argument('--resume', help='prior audit folder name inside the state directory, with --now')
    parser.add_argument('--browser-confirm', action='store_true')
    parser.add_argument('--stop-file', type=Path, help='optional absolute dashboard pause path for --now')
    parser.add_argument('--panel-identity', nargs=2, type=int, metavar=('UID', 'GID'))
    args = parser.parse_args()
    if args.rebuild_summary is not None:
        if (not args.out or args.browser_confirm or args.save_rounds or any(v is not None for v in (
                args.run_plan, args.resume, args.stop_file, args.panel_identity, args.zone, args.at, args.day))):
            parser.error('use --rebuild-summary with --out and no execution options')
        try:
            result = rebuild_summary(args.snapshot, args.directory, args.groups, args.first, args.second,
                                     args.rebuild_summary, args.out, datetime.now(timezone.utc), args.protect_file)
        except (ValueError, OSError, TypeError, RecursionError, RuntimeError, KeyError, OverflowError):
            parser.error('check completed queue, snapshot, protection file and unused output path')
        print(json.dumps(result, indent=2))
        return 0
    if args.out is not None:
        parser.error('--out requires --rebuild-summary')
    cancelled = False

    def request_stop(_signal, _frame):
        nonlocal cancelled
        cancelled = True

    previous = signal.signal(signal.SIGTERM, request_stop)
    try:
        if args.schedule_file is not None:
            if any(v is not None for v in (args.at, args.zone, args.day)):
                parser.error('do not override calendar fields with --schedule-file')
            schedule = load_calendar(args.schedule_file)
        else:
            schedule = Schedule(args.frequency or 'off', args.at if args.at is not None else '03:00',
                                args.zone if args.zone is not None else 'UTC', args.day)
        result = execute(args.snapshot, args.directory, args.groups, args.first, args.second,
                         schedule, manual=args.now, expected=args.run_plan,
                         browser_confirm=args.browser_confirm, identity=args.panel_identity,
                         stop_file=args.stop_file, cancelled=lambda: cancelled, resume=args.resume, protect_file=args.protect_file,
                         save_rounds=args.save_rounds)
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

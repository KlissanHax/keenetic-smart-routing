"""A single, confirmed site check inside the same serial queue as list audits."""
from datetime import datetime, timedelta, timezone
from html import escape
import json
import hashlib
import re
import secrets

from confirmation_runner import run_controlled
from confirmation import _statuses, _visible_errors, has_browser_challenge
from control_review import review_candidate, DeferredCandidate
from domain_policy import service_check
from export_selection import domain_name
from interface_compare import bounded_measure
from inventory_diff import load_snapshot, normalize, snapshot_fingerprint
from maintenance_scan import has_rate_limit
from private_file import write_private_new
from rule_review import CoverageIndex


class SiteArchiveFull(ValueError):
    """Only site checks need space in this archive."""


def archive_full(directory):
    return any(index >= 32 for index, _ in enumerate(directory.glob('site-*.json'), 1))


def settings(reference, context):
    if not re.fullmatch(r'[A-Za-z0-9_-]{1,32}', context):
        raise ValueError('invalid network label')
    return domain_name(reference), context


def site_name(value, reference):
    name = domain_name(value)
    if name.split('.')[-2:] == reference.split('.')[-2:]:
        raise ValueError('choose an independent reference')
    return name


def verdict(data, name, context, first, second, now, *, recovery=False):
    """A positive result allows only manual review and expires with the evidence."""
    items = data['comparisons']
    if any(has_rate_limit(row) for row in data['control_series']['comparisons']):
        return 'reference_limited', None
    if any(has_rate_limit(row) for row in items):
        return 'limited', None
    for label, series in (('browser_challenge', items), ('reference_challenge', data['control_series']['comparisons'])):
        if any(any(has_browser_challenge(path) for path in row['observations']) for row in series):
            return label, None
    if data['error_type']:
        reason = {'ControlUnavailable': 'control',
                  'TargetResolutionFailed': 'dns_target',
                  'ExitResolutionFailed': 'dns_exit'}.get(data['error_type'], 'unknown')
        return reason, None
    if any(row.get('egress_distinct') is not True for row in items):
        return 'paths', None
    if recovery:
        if (data.get('control_review') or {}).get('state') == 'recovery_manual_review':
            return 'recovery_review', None
        return 'recovery_incomplete', None
    if data['review']['state'] == 'first_interface_root_responded_latest':
        if service_check(name):
            return 'service_answered', None
        if len(items) > 1:
            return 'recovered', None
        return 'answered', None
    try:
        result = review_candidate(data, name, context, first, second, now.isoformat())
    except DeferredCandidate as exc:
        return str(exc), None
    except (ValueError, TypeError, KeyError, OverflowError):
        return 'unknown', None
    if service_check(name):
        return 'sensitive_scope_review', None
    return 'review', result['evidence_deadline_utc']


def describe_path(observation):
    """Keep raw errors, addresses and redirect destinations out of the web page."""
    if observation.get('egress_stable') is not True:
        return 'выход не подтверждён'
    if has_browser_challenge(observation):
        return 'сайт запросил проверку браузера'
    codes = _statuses(observation)
    if codes:
        if all(200 <= code < 300 for code in codes):
            return 'страница ответила'
        return 'HTTP ' + ', '.join(map(str, sorted(set(codes))))
    errors = _visible_errors(observation)
    if errors == ['TimeoutError']:
        return 'ответа не дождались'
    if errors == ['ConnectionResetError']:
        return 'соединение сброшено'
    if errors and all(error.startswith('SSL') for error in errors):
        return 'ошибка защищённого соединения'
    return 'нет однозначного результата'


def round_notes(data):
    lines = []
    for label, series in (('Сайт', data), ('Контроль', data['control_series'])):
        for index, row in enumerate(series['comparisons'], 1):
            first, second = row['observations']
            lines.append((index, label, describe_path(first), describe_path(second)))
    return sorted(lines, key=lambda row: row[0])


def measure(session, name, *, recovery=False):
    ref, context = session.controls
    site_name(name, ref)
    if archive_full(session.root):
        raise SiteArchiveFull('archive full')

    earliest = None

    def probe(*args):
        nonlocal earliest
        if session.should_stop():
            raise InterruptedError()
        session._check()
        if snapshot_fingerprint(load_snapshot(session.source)) != session.manual['job']['snapshot']:
            raise ValueError('snapshot changed')
        binding = {'binding_socket': session.binding_socket} if session.binding_socket is not None else {}
        row = bounded_measure(*args, cancelled=session.cancel.is_set, **binding)
        if args[0] == name:
            earliest = datetime.fromisoformat(row['started_at']).astimezone(timezone.utc) + timedelta(minutes=5)
        return row

    def sleep(seconds):
        if session.cancel.wait(seconds) or session.should_stop():
            raise InterruptedError()

    def progress(stage, index, total):
        with session.lock:
            session.site_progress = (name, stage, index, earliest if stage == 'waiting' else None)

    data = run_controlled(name, session.first, session.second, control=ref, context_label=context,
                          probe=probe, utcnow=session.clock, sleep=sleep, progress=progress,
                          recovery=recovery)
    if session.should_stop():
        return None
    session._check()
    now = session.clock()
    reason, expiry = verdict(data, name, context, session.first, session.second, now, recovery=recovery)
    if reason == 'review':
        snapshot = load_snapshot(session.source)
        coverage = CoverageIndex(normalize(snapshot))
        if (snapshot_fingerprint(snapshot) != session.manual['job']['snapshot']
                or coverage.includes[name] or coverage.warnings(name)):
            reason, expiry = 'overlap', None
    payload = json.dumps(data, ensure_ascii=True)
    if len(payload) > 65536:
        raise ValueError('oversized site result')
    filename = 'site-' + secrets.token_hex(16) + '.json'
    write_private_new(session.root / filename, payload, sync=True)
    return dict(name=name, reason=reason, expiry=expiry, filename=filename, finished=now,
                evidence_sha256=hashlib.sha256(payload.encode('utf-8')).hexdigest(),
                targets=len(data['comparisons']), references=len(data['control_series']['comparisons']),
                retry_after=now + timedelta(minutes=5), notes=round_notes(data),
                interfaces=(session.first, session.second), recovery=recovery)


def summary(result, now):
    reason = result['reason']
    if result['expiry']:
        if not result['finished'] <= now <= datetime.fromisoformat(result['expiry']):
            reason = 'expired'
    message = {
        'limited': 'Сайт ограничил частоту запросов. Отдельная повторная проверка этого домена отключена до конца сеанса.',
        'reference_limited': 'Контрольный сайт ограничил запросы. Проверки отдельных доменов остановлены до конца сеанса.',
        'browser_challenge': 'Сайт запросил проверку браузера. Откройте страницу в браузере для диагностики.',
        'reference_challenge': 'Контрольный сайт запросил проверку браузера. Для следующего сеанса выберите другой контрольный сайт.',
        'overlap': 'В снимке уже есть связанные правила или снимок изменился. Проверьте маршрут и исключения.',
        'control': 'Контрольный сайт тоже не прошёл проверку. Сначала проверьте соединение.',
        'dns_target': 'Системный DNS не дал пригодного IPv4-адреса для основного или контрольного сайта. Сверьте DNS-ответы перед повтором.',
        'dns_exit': 'Системный DNS не дал адреса сервису проверки выходов. Сначала проверьте DNS и оба подключения.',
        'paths': 'Разные выходы в интернет не подтверждены. Проверьте подключения.',
        'answered': 'При последней проверке главная страница ответила по первому пути. Добавление в VPN пока не нужно.',
        'recovered': 'После сбоя страница снова ответила по первому пути. Устойчивой разницы нет. Оставьте маршрут без изменений.',
        'recovery_review': 'Сайт и контрольный сайт ответили по обоим путям в трёх раундах. Сверьте результат с решением об исключении и проверьте нужную функцию напрямую.',
        'recovery_incomplete': 'Повторная проверка не подтвердила три успешных раунда с контрольным сайтом. Оставьте запись в списке.',
        'service_answered': 'Главная страница ответила по первому пути. Работа самого сервиса ещё не проверена.',
        'http_policy_review': 'Сайт трижды вернул HTTP 403 или 451. Это может быть политикой сайта. Проверьте вручную.',
        'sensitive_scope_review': 'Нужна проверка функции сервиса и связанных правил. Одной страницы недостаточно.',
        'review': 'Три сбоя на первом пути. Второй путь и контрольный сайт работали. Можно рассмотреть добавление в VPN после сверки пересечений. Причина сбоя не установлена.',
        'expired': 'Срок проверки для предложения истёк. Для решения нужны свежие данные.',
    }.get(reason, 'Данных недостаточно. Проверьте DNS и доступность обоих подключений перед повтором.')
    advice = service_check(result['name'])
    if advice:
        message += ' ' + escape(advice)
    if reason == 'review':
        until = datetime.fromisoformat(result['expiry']).astimezone(timezone.utc)
        message += ' Сверьте результат до ' + until.strftime('%d.%m.%Y %H:%M UTC') + '.'
    first, second = map(escape, result['interfaces'])
    details = ''.join(
        f'<li>{label} · раунд {index}. <code>{first}</code> — {one}. <code>{second}</code> — {two}.</li>'
        for index, label, one, two in result['notes'])
    if details:
        details = '<details><summary>Что показали оба подключения</summary><ul>' + details + '</ul></details>'
    title = 'Последняя проверка перед исключением' if result.get('recovery') else 'Последняя проверка одного домена'
    return ('<section><h2>' + title + '</h2><code>' + escape(result['name']) +
            '</code><p>' + message + '</p>' + details + '<p>Маршруты не изменены.</p>'
            f"<p>Замеров сайта — {result['targets']}, контрольных — {result['references']}. "
            + escape(result['finished'].isoformat(timespec='seconds')) +
            '</p><details><summary>Файл замеров</summary>'
            '<p>В закрытой папке сеанса · <code>' + escape(result['filename']) +
            '</code>. Содержит сетевые адреса. Для строгой проверки используйте его вместо paired.json.</p>'
            '</details></section>')

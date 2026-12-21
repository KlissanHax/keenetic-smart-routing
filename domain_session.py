"""A single, confirmed site check inside the same serial queue as list audits."""
from datetime import datetime, timedelta
from html import escape
import json
import re
import secrets

from confirmation_runner import run_controlled
from control_review import review_candidate, DeferredCandidate
from domain_policy import service_check
from export_selection import domain_name
from interface_compare import bounded_measure
from inventory_diff import load_snapshot, normalize, snapshot_fingerprint
from maintenance_scan import has_rate_limit
from private_file import write_private_new
from rule_review import CoverageIndex


def settings(reference, context):
    if not re.fullmatch(r'[A-Za-z0-9_-]{1,32}', context):
        raise ValueError('invalid network label')
    return domain_name(reference), context


def site_name(value, reference):
    name = domain_name(value)
    if name.split('.')[-2:] == reference.split('.')[-2:]:
        raise ValueError('choose an independent reference')
    return name


def verdict(data, name, context, first, second, now):
    """A positive result allows only manual review and expires with the evidence."""
    items = data['comparisons']
    if any(has_rate_limit(row) for row in data['control_series']['comparisons']):
        return 'reference_limited', None
    if any(has_rate_limit(row) for row in items):
        return 'limited', None
    if data['error_type']:
        return ('control' if data['error_type'] == 'ControlUnavailable' else 'unknown'), None
    if any(row.get('egress_distinct') is not True for row in items):
        return 'paths', None
    if data['review']['state'] == 'first_interface_root_responded_latest':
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


def measure(session, name):
    ref, context = session.controls
    site_name(name, ref)
    if sum(1 for _ in session.root.glob('site-*.json')) >= 32:
        raise ValueError('archive full')

    def probe(*args):
        if session.should_stop():
            raise InterruptedError()
        session._check()
        if snapshot_fingerprint(load_snapshot(session.source)) != session.manual['job']['snapshot']:
            raise ValueError('snapshot changed')
        return bounded_measure(*args)

    def sleep(seconds):
        if session.cancel.wait(seconds) or session.should_stop():
            raise InterruptedError()

    def progress(stage, index, total):
        with session.lock:
            session.site_progress = (name, stage, index)

    data = run_controlled(name, session.first, session.second, control=ref, context_label=context,
                          probe=probe, utcnow=session.clock, sleep=sleep, progress=progress)
    if session.should_stop():
        return None
    session._check()
    now = session.clock()
    reason, expiry = verdict(data, name, context, session.first, session.second, now)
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
                targets=len(data['comparisons']), references=len(data['control_series']['comparisons']),
                retry_after=now + timedelta(minutes=5))


def summary(result, now):
    reason = result['reason']
    if result['expiry']:
        if not result['finished'] <= now <= datetime.fromisoformat(result['expiry']):
            reason = 'expired'
    message = {
        'limited': 'Сайт ограничил частоту запросов. Отдельная повторная проверка этого домена отключена до конца сеанса.',
        'reference_limited': 'Контрольный сайт ограничил запросы. Проверки отдельных доменов остановлены до конца сеанса.',
        'overlap': 'В снимке уже есть связанные правила или снимок изменился. Проверьте маршрут и исключения.',
        'control': 'Контрольный сайт тоже не прошёл проверку. Сначала проверьте соединение.',
        'paths': 'Разные выходы в интернет не подтверждены. Проверьте подключения.',
        'answered': 'При последней проверке главная страница ответила по первому пути. Добавление в VPN пока не нужно.',
        'http_policy_review': 'Сайт трижды вернул HTTP 403 или 451. Это может быть политикой сайта. Проверьте вручную.',
        'sensitive_scope_review': 'Нужна проверка функции сервиса и связанных правил. Одной страницы недостаточно.',
        'review': 'Три сбоя на первом пути. Второй путь и контрольный сайт работали. Можно рассмотреть добавление в VPN после сверки пересечений. Причина сбоя не установлена.',
        'expired': 'Срок проверки для предложения истёк. Для решения нужны свежие данные.',
    }.get(reason, 'Данных недостаточно. Проверьте DNS и доступность обоих подключений перед повтором.')
    return ('<section><h2>Последняя проверка одного домена</h2><code>' + escape(result['name']) +
            '</code><p>' + message + '</p><p>Маршруты не изменены.</p>'
            f"<p>Замеров сайта — {result['targets']}, контрольных — {result['references']}. "
            + escape(result['finished'].isoformat(timespec='seconds')) +
            '</p><details><summary>Файл замеров</summary>'
            '<p>В закрытой папке сеанса · <code>' + escape(result['filename']) +
            '</code>. Содержит сетевые адреса. Для строгой проверки используйте его вместо paired.json.</p>'
            '</details></section>')

"""Reconcile one removal candidate offline. No live access or write authority."""
import hashlib
import json
from datetime import datetime, timedelta, timezone
from html import escape

from confirmation import _time
from domain_policy import service_check, read_protected, protected_scope
from control_review import healthy_pair, recovery_context
from inventory_diff import load_snapshot, normalize, read_bounded_file, snapshot_fingerprint
from maintenance_scan import checked_notes
from manual_apply import read_receipt, undo_plan, unique_fields
from rule_review import CoverageIndex
from verify_import import snapshot_source, timestamps_ordered


class Deferred(ValueError):
    """Fixed, user-facing reason. Never include a path or untrusted input."""


def review(before, current, receipt, notes_path, report_path, series, context, direct, vpn, now, *, route=None, protected=frozenset()):
    name, group = receipt['domain'], receipt['group']
    if protected_scope(name, protected):
        raise Deferred('Личная защита запрещает исключение этого домена или связанного правила.')
    if service_check(name):
        raise Deferred(service_check(name))
    route = vpn if route is None else route
    if (snapshot_source(before) != 'rc' or snapshot_source(current) != 'rc'
            or not timestamps_ordered(before, current) or receipt['interface'] != route or direct in (vpn, route)):
        raise Deferred('Проверьте порядок снимков и выбранное VPN-подключение.')
    plan = undo_plan(before, current, receipt, group, route, name)
    groups = normalize(current)
    if len(plan['routes']) != 1 or groups[group]['excluded_entries'] or CoverageIndex(groups).warnings(name):
        raise Deferred('Есть пересечения, исключения или несколько привязок к маршрутам.')
    notes, report, saved = checked_notes(current, group, notes_path, report_path, now)
    if not any(row == {'domain': name, 'decision': 'review_for_removal'} for row in notes['choices']):
        raise Deferred('В решениях этот домен не отмечен для рассмотрения.')
    samples = saved['histories'][name]
    if report['reason'] != 'completed':
        raise Deferred('Проверка этой части списка не завершена. Закончите проверку или повторите её для одного домена.')
    if saved['paths_unverified'] or saved['interfaces'] != [direct, vpn]:
        raise Deferred('Проверьте, что сравнивали прямое подключение и VPN именно в таком порядке.')
    if saved['errors']:
        raise Deferred('В этой части списка были ошибки. Повторите проверку выбранного домена отдельно.')
    if (len(samples) != 3
            or _time(samples[0]['started_at']) < _time(current['created_at'])
            or not all(healthy_pair(item) for item in samples)):
        raise Deferred('Исходная проверка не подтверждает три успешных ответа на обоих подключениях.')
    verdict = recovery_context(series, now.isoformat())
    if (verdict['domain'] != name or verdict['state'] != 'recovery_manual_review'
            or series.get('context_label') != context
            or [item['interface'] for item in series['comparisons'][0]['observations']] != [direct, vpn]):
        raise Deferred('Сверьте домен, сеть, порядок подключений и ответы контрольного сайта.')
    if _time(series['comparisons'][0]['started_at']) <= _time(notes['created_at']):
        raise Deferred('После сохранения решения нужна новая проверка с контрольным сайтом.')
    latest = _time(series['comparisons'][-1]['started_at'])
    if (now - latest).total_seconds() > 600:
        raise Deferred('Последний замер старше десяти минут. Повторите проверку перед исключением.')
    # A previous batch or either control series can age out before the last probe does.
    expires = min(latest + timedelta(minutes=10),
                  min(_time(part['comparisons'][0]['started_at']) for part in
                      (series, series['control_series'])) + timedelta(hours=1),
                  min(_time(item['started_at']) for history in saved['histories'].values()
                      for item in history) + timedelta(days=1))
    payload = ['cleanup-v1', snapshot_fingerprint(before), receipt, notes, series, context, direct, vpn]
    if protected:
        payload.append(sorted(protected))
    digest = hashlib.sha256(json.dumps(payload, sort_keys=True, allow_nan=False).encode()).hexdigest()
    return dict(domain=name, group=group, expires=expires, remaining=plan['rows_used'] - 1, cleanup_sha256=digest,
                network_changes=False, automatic_removal_allowed=False, actual_route_verified=False)


def check_files(original, receipt, options, expected=None, *, now=None, protect_file=None):
    current_path, notes, report, history, context, direct, vpn, *route = options
    if len(route) > 1:
        raise ValueError('unexpected interface mapping')
    current = load_snapshot(current_path)
    series = json.loads(read_bounded_file(history, 65536, require_stable=True).decode('utf-8-sig'),
                        object_pairs_hook=unique_fields)
    if not isinstance(series, dict):
        raise ValueError('invalid recovery input')
    result = review(original, current, receipt, notes, report, series, context, direct, vpn,
                    now or datetime.now(timezone.utc), route=route[0] if route else None,
                    protected=read_protected(protect_file))
    if expected is not None and result['cleanup_sha256'] != expected:
        raise Deferred('Решение или данные проверки изменились. Повторите сверку.')
    return result['cleanup_sha256']


def render(server, fingerprint, now):
    title = '<h2>Сверка решения об исключении</h2>'
    try:
        current = load_snapshot(server.inventory_full_path)
        if snapshot_fingerprint(current) != fingerprint:
            raise Deferred('Снимок изменился. Обновите страницу.')
        notes, context, direct, vpn, *route = server.cleanup_review
        series = json.loads(read_bounded_file(server.confirmation_path, 65536, require_stable=True)
                            .decode('utf-8-sig'), object_pairs_hook=unique_fields)
        result = review(load_snapshot(server.inventory_before_path), current,
                        read_receipt(server.addition_result_path), notes, server.maintenance_report_path,
                        series, context, direct, vpn, now, route=route[0] if route else None,
                        protected=read_protected(getattr(server, 'protect_file', None)))
    except Deferred as exc:
        reason = str(exc)
    except (OSError, ValueError, TypeError, KeyError, IndexError, AttributeError, OverflowError, RecursionError):
        reason = 'Проверьте квитанцию, снимки, дату замеров и соответствие решения исходному отчёту.'
    else:
        return (title + '<p>Файлы согласуются для <code>' + escape(result['domain']) +
                '</code> в списке <code>' + escape(result['group']) +
                '</code>. После исключения останется записей — ' + str(result['remaining']) +
                '.</p><p>Сайт ответил по обоим путям во всех трёх раундах ревизии. После вашего решения '
                'прошли ещё три раунда с контрольным сайтом. Страница отвечала, но вход и загрузку содержимого '
                'нужно проверить отдельно.</p><p>Срок действия замеров до <strong>' +
                result['expires'].astimezone(timezone.utc).strftime('%d.%m.%Y %H:%M:%S UTC') +
                '</strong>. При изменении списка нужна новая сверка.</p><p>Маршрут Keenetic — <code>' + escape(route[0] if route else vpn) +
                '</code>. VPN в Linux — <code>' + escape(vpn) +
                '</code>. Проверьте, что это один туннель. Соответствие указано оператором.</p>'
                '<p>Код сверки для сравнения с предпросмотром на роутере</p><code style="overflow-wrap:anywhere">' +
                result['cleanup_sha256'] + '</code><p>Проверьте нужную функцию без VPN и текущие правила на роутере. '
                'Сверка выполнена по файлам. Список не изменён.</p>')
    return title + '<p>Оставьте запись в VPN. ' + escape(reason) + '</p>'

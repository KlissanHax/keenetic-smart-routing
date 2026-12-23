"""Local dashboard with optional, instance-specific cooperative stop."""
import argparse
import base64
import binascii
import hashlib
from datetime import datetime, timedelta, timezone
import ipaddress
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import math
import os
import re
from pathlib import Path
import secrets
import time
from control_review import DeferredCandidate
from urllib.parse import parse_qsl, urlencode, urlsplit

from static_report import SIGNAL_LABELS, render, persistence_message
from process_hint import inspect_observer, latest_lifecycle, lifecycle_freshness
from report import summarize
from review_queue import make_queue, attach_available
from comparison_store import load_directory
from inventory_diff import load_snapshot, normalize, open_regular_file, read_bounded_file, snapshot_fingerprint
from rule_review import at_or_below, review_groups, CoverageIndex
from export_selection import domain_name
from export_selection import make_selection
from import_plan import capacity, clustered_domains
from managed_group_guard import inspect as inspect_managed_group, REVIEW_LIMITATIONS
from managed_group_guard import inspect_candidate as inspect_managed_candidate
from mutation_audit import audit as audit_mutation
from recovery_review import assess as assess_recovery
from rehearsal import rehearse
from domain_policy import gaming_platform_scope, shared_platform_scope, excluded_from_vpn, onion_name, service_check, protected_scope, read_protected
from passive_review import passive_choices
from verify_import import verify as verify_import, snapshot_source, timestamps_ordered
from verify_removal import detect_one as detect_saved_removal
from confirmation import VISIBLE_ERRORS, _statuses, _first_outcome, has_browser_challenge, evaluate as evaluate_confirmation
from maintenance_scan import MAX_DOMAINS, batch_digest, checkpoint_round, resume_plan, prepare as prepare_batch, sequence_summary, sequence_progress, read_sequence_reports, pause_identity
from dns_compare import read_dns_comparison, dns_proposal_guard
from manual_apply import undo_plan, read_receipt, proposal, proposal_digest, unique_fields, check_proposal, RuleConflict, CapacityError, prepare as prepare_manual_apply
from dns_overlap import compare as compare_dns_overlap, extract as extract_dns_answers
from html import escape
from private_file import write_private_new
from stop_control import open_control_dir, request_stop, eligible_instance, instance_ended

MAX_QUEUE_BYTES = 5 * 1024 * 1024
MAX_LOG_TAIL_BYTES = 64 * 1024
MAX_LOG_LINES = 30
MAX_LOG_LINE_CHARS = 1000
MAX_INVENTORY_BYTES = 65536
CONTROL_STYLE = ('<!doctype html><html lang="ru"><meta charset="utf-8">'
                 '<meta name="viewport" content="width=device-width,initial-scale=1">'
                 '<style>body{font:16px system-ui,sans-serif;background:#101820;color:#edf2f6;'
                 'max-width:760px;margin:3rem auto;padding:0 1.5rem;line-height:1.55}'
                 'p{color:#c6d2dc}a{color:#9dc9ec}button{font:inherit;padding:.7rem 1rem;'
                 'background:#b7313b;color:white;border:0;border-radius:.4rem;cursor:pointer}'
                 'form{margin:1.4rem 0}body{overflow-wrap:anywhere}button,input,textarea,select{max-width:100%;box-sizing:border-box}'
                 'input:not([type=checkbox]):not([type=radio]),select,textarea{font:inherit;color:#edf2f6;background:#142533;'
                 'border:1px solid #53697c;border-radius:.45rem;padding:.55rem .7rem}'
                 'textarea{width:100%;font:14px ui-monospace,monospace}summary{cursor:pointer}'
                 '@media(max-width:560px){body{margin:1rem auto;padding:0 .9rem}h1{font-size:1.5rem}h2{font-size:1.2rem}}'
                 '</style>')


REVIEW_STYLE = """<style>
body{max-width:980px;overflow-wrap:anywhere;margin:1.75rem auto}
.metrics{display:grid;grid-template-columns:repeat(4,1fr);gap:.6rem;margin:1rem 0}
.metrics div{background:#19303b;border-radius:.65rem;padding:.7rem 1rem}
.metrics dt{color:#c4dbe3;font-size:.86rem}
.metrics dd{margin:0;color:#91efdc;font-size:1.55rem;font-weight:650;font-variant-numeric:tabular-nums}
.info summary{cursor:pointer;color:#aec6db}
.info p{font-size:.9rem}
h1{margin:.65rem 0 .25rem}
.stamp{margin:0 0 .75rem;color:#afc2d0;font-size:.9rem}
@media(max-width:720px){.metrics{grid-template-columns:repeat(2,1fr)}}
nav.review{display:flex;flex-wrap:wrap;gap:.55rem;margin:1rem 0}
nav.review a{background:#203345;color:#cae4ff;padding:.45rem .8rem;border-radius:.5rem;text-decoration:none}
nav.review a:hover,summary:hover{background:#2a4257}
.review-group{background:#15232f;border:1px solid #314555;border-radius:14px;padding:1rem;margin:1.25rem 0}
.review-group h2{margin:0;font:600 1.15rem system-ui}
.review-group p{font-size:.88rem;margin:.5rem 0 1rem}
.review-group ul{list-style:none;padding:0;margin:0}
.review-group li{border-top:1px solid #314555;padding:.65rem .5rem}
.review-group small{display:block;color:#b8cdda;margin-top:.25rem}
.review-group code{color:#e8f4ff;font-size:.95rem}
.review-group summary{cursor:pointer;padding:.65rem .5rem;border-radius:.4rem;color:#bedaf0}
.review-group summary strong{float:right;font-variant-numeric:tabular-nums}
.decision-row{padding:1rem 0;border-top:1px solid #314555;display:grid;grid-template-columns:minmax(0,1fr) auto;gap:.45rem 1rem;align-items:center}
.decision-row label{color:#e8f4ff;font-weight:600}
.decision-row small{color:#bed1df;grid-column:1/-1}
.decision-row select{min-width:0;width:100%}
.review-actions{display:flex;flex-wrap:wrap;gap:.6rem;align-items:center;margin:1rem 0}
.review-actions a{padding:.55rem .85rem;border-radius:.55rem;background:#203345;color:#cae4ff;text-decoration:none}
.review-actions a.primary,button.primary{color:#072f2b;background:#8ae3cf;font-weight:600}
.review-actions a.stop{background:#40252f;color:#ffb6ba}
.review-actions a:hover{outline:2px solid currentColor}
@media(max-width:620px){.decision-row{grid-template-columns:minmax(0,1fr)}}
.review-group details[open] summary{color:#8ae3cf}
.review-group details[open].attention summary{color:#ffd590}
:focus-visible{outline:2px solid #8ae3cf;outline-offset:3px}
@media(max-width:560px){body{padding:0 .8rem;font-size:15px}h1{font-size:1.5rem}.review-group{padding:.75rem}}
</style>"""


def snapshot_time(value):
    try:
        stamp = datetime.fromisoformat(value)
        if stamp.tzinfo is not None:
            return stamp.astimezone(timezone.utc).strftime('%d.%m.%Y · %H:%M UTC')
    except (ValueError, OverflowError):
        pass
    return escape(value)


def review_sections(buckets):
    labels = [('conflict', 'Расхождения между отчётами'), ('difference', 'Повторяющиеся различия'), ('recovery', 'Возможное восстановление'),
              ('limited', 'Сервер ограничил запросы'), ('unclear', 'Недостаточно данных'),
              ('special', 'Исключены из обычных проверок'), ('scope', 'Общие платформы и игры'),
              ('other', 'Остальные домены')]
    sections = []
    for key, label in labels:
        rows = buckets.get(key, [])
        if not rows:
            continue
        attributes = ' open class="attention"' if key in ('conflict', 'difference', 'limited') else ''
        if key == 'recovery':
            attributes = ' open'
        sections.append('<details' + attributes + '><summary><strong>' + str(len(rows)) +
                        '</strong>' + label + '</summary><ul>' + ''.join(rows) + '</ul></details>')
    return ''.join(sections)


def read_inventory_summary(path):
    data = read_bounded_file(path, MAX_INVENTORY_BYTES)
    item = json.loads(data.decode('utf-8-sig'))
    if (not isinstance(item, dict) or item.get('network_changes') is not False
            or not isinstance(item.get('created_at'), str) or len(item['created_at']) > 40
            or not isinstance(item.get('groups'), list) or len(item['groups']) > 100):
        raise ValueError('invalid inventory summary')
    for group in item['groups']:
        if not isinstance(group, dict) or set(group) != {'entry_count', 'ru_count', 'route_count'}:
            raise ValueError('invalid inventory counts')
        if any(not isinstance(value, int) or isinstance(value, bool) or not 0 <= value <= 100000
               for value in group.values()) or group['ru_count'] > group['entry_count']:
            raise ValueError('invalid inventory counts')
    return item


def read_dns_overlap(paths, resolver):
    if not isinstance(paths, (tuple, list)) or len(paths) != 2 or not resolver:
        raise ValueError('two reports and a resolver are required')
    reports = [json.loads(read_bounded_file(path, 65536, require_stable=True).decode('utf-8-sig'))
               for path in paths]
    return compare_dns_overlap(*reports, resolver)


def read_fqdn_runtime(path):
    data = json.loads(read_bounded_file(path, 512 * 1024, require_stable=True).decode('utf-8-sig'))
    if (not isinstance(data, dict) or data.get('network_changes') is not False
            or not isinstance(data.get('created_at'), str) or not 1 <= len(data['created_at']) <= 40
            or not isinstance(data.get('matches'), list) or len(data['matches']) > 300
            or type(data.get('total_matches')) is not int or not len(data['matches']) <= data['total_matches'] <= 100000
            or type(data.get('matches_truncated')) is not bool
            or data['matches_truncated'] != (data['total_matches'] > len(data['matches']))
            or type(data.get('malformed_matching_or_address_lines')) is not int
            or not 0 <= data['malformed_matching_or_address_lines'] <= 100000):
        raise ValueError('invalid runtime FQDN report')
    target = ipaddress.ip_address(data.get('target_address'))
    if not target.is_global or target.is_multicast:
        raise ValueError('invalid runtime target')
    for item in data['matches']:
        if not isinstance(item, dict) or set(item) != {'policy', 'group', 'domain', 'parent'}:
            raise ValueError('invalid runtime match')
        for key in ('policy', 'group', 'domain', 'parent'):
            value = item[key]
            if value is None and key in ('policy', 'parent'):
                continue
            if not isinstance(value, str) or not re.fullmatch(r'[A-Za-z0-9_.-]{1,253}', value):
                raise ValueError('invalid runtime match name')
    return data


def read_inventory_full(path):
    snapshot = load_snapshot(path)
    parsed = normalize(snapshot)
    created = snapshot.get('created_at')
    if not isinstance(created, str) or len(created) > 40:
        raise ValueError('invalid snapshot timestamp')
    if sum(len(g['entries']) + len(g['excluded_entries']) for g in parsed.values()) > 5000:
        raise ValueError('inventory exceeds dashboard display limit')
    return {'created_at': created, 'groups': parsed, 'fingerprint': snapshot_fingerprint(snapshot)}


def calendar_page(path, query, now, download):
    if path is None or query:
        return schedule_preview(query, now, download=download)
    from audit_queue import load_calendar
    schedule = load_calendar(path)
    values = dict(frequency=schedule.frequency, at=schedule.at, zone=schedule.zone)
    if schedule.day is not None:
        values['weekday' if schedule.frequency == 'weekly' else 'monthday'] = schedule.day
    body = schedule_preview(urlencode(values), now, download=download)
    if download:
        return body
    return ('<p>Показаны настройки из файла расписания. Работа внешнего планировщика '
            'не проверялась. Изменения в форме не перезаписывают файл.</p>' + body)


def schedule_preview(query, now, *, download=False):
    """Stateless calendar. No configuration is loaded or written here."""
    from audit_schedule import Schedule
    # An empty query on first open is valid. Python 3.9's strict parser rejects it.
    fields = parse_qsl(query, strict_parsing=True, keep_blank_values=True, max_num_fields=5) if query else []
    values = dict(fields)
    if len(fields) != len(values) or set(values) - {'frequency', 'at', 'zone', 'weekday', 'monthday'}:
        raise ValueError('unexpected setting')
    frequency = values.get('frequency', 'off')
    hour = values.get('at', '03:00')
    zone = values.get('zone', 'UTC')
    weekday = values.get('weekday', '1')
    monthday = values.get('monthday', '1')
    if not re.fullmatch('[1-7]', weekday) or not re.fullmatch('[1-9]|[12][0-9]|3[01]', monthday):
        raise ValueError('invalid day')
    chosen = {'weekly': int(weekday), 'monthly': int(monthday)}.get(frequency)
    schedule = Schedule(frequency, hour, zone, chosen)
    if download:
        from dataclasses import asdict
        return json.dumps(dict(version=1, schedule=asdict(schedule)), indent=2) + '\n'
    def options(rows, selected):
        return ''.join('<option value="' + key + '"' + (' selected' if key == selected else '') +
                       '>' + label + '</option>' for key, label in rows)
    modes = [('off', 'Выключено'), ('daily', 'Ежедневно'), ('weekly', 'Еженедельно'), ('monthly', 'Ежемесячно')]
    week = ['Понедельник', 'Вторник', 'Среда', 'Четверг', 'Пятница', 'Суббота', 'Воскресенье']
    form = ('<style>.calendar{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,240px),1fr));gap:1rem}'
            '.calendar label{display:grid;gap:.35rem;min-width:0}.calendar select,.calendar input{width:100%;min-width:0}'
            '.calendar button{background:#146450;align-self:end}ol{line-height:2}</style>'
            '<nav class="review"><a href="/maintenance">К ревизии</a></nav>'
            '<h1>Расписание проверок</h1><p>Предпросмотр. На роутере ничего не меняется. Проверки не запускаются.</p>'
            '<form class="calendar" method="get" action="/schedule">'
            '<label>Периодичность<select name="frequency">' + options(modes, frequency) + '</select></label>'
            '<label>Время<input required type="time" name="at" value="' + escape(hour) + '"></label>'
            '<label>Для еженедельной проверки<select name="weekday">' +
            options([(str(i), name) for i, name in enumerate(week, 1)], weekday) + '</select></label>'
            '<label>Для ежемесячной проверки<select name="monthday">' +
            options([(str(i), str(i)) for i in range(1, 32)], monthday) + '</select></label>'
            '<label>Часовой пояс<input required name="zone" list="zones" maxlength="80" value="' +
            escape(zone) + '"></label><datalist id="zones"><option value="UTC"><option value="Europe/Moscow"></datalist>'
            '<button type="submit">Показать даты</button>'
            '<button type="submit" formaction="/schedule.json">Скачать расписание</button></form>'
            '<p>Файл содержит только выбранное время и периодичность. Для запуска по расписанию '
            'его нужно передать очереди проверок. Скачивание файла не отключает ранее настроенные задания.</p>')
    if frequency == 'off':
        return form + '<p>По выбранным параметрам регулярных запусков нет.</p>'
    rows = []
    for _ in range(3):
        now = schedule.next_after(now)
        rows.append('<li><time datetime="' + now.isoformat() + '">' + week[now.weekday()] +
                    ', ' + now.strftime('%d.%m.%Y в %H:%M') + '</time></li>')
    return (form + '<h2>Ближайшие даты · ' + escape(zone) + '</h2><ol>' + ''.join(rows) + '</ol>' +
            ('<p>Если выбранного числа нет, проверка приходится на последний день месяца.</p>'
             if frequency == 'monthly' and chosen > 28 else ''))


DECISION_FORM_LIMIT = 8
DECISION_FORM_TTL = 600


class DecisionForms:
    """Bounded single-use tickets for independent review tabs on the serial HTTPServer."""
    def __init__(self):
        self.pending = {}

    def prune(self, now):
        self.pending = {key: item for key, item in self.pending.items()
                        if 0 <= now - item[0] <= DECISION_FORM_TTL}

    def issue(self, *values):
        now = time.monotonic()
        self.prune(now)
        if len(self.pending) >= DECISION_FORM_LIMIT:
            del self.pending[next(iter(self.pending))]
        token = secrets.token_urlsafe(32)
        self.pending[token] = (now, *values)
        return token

    def take(self, token):
        self.prune(time.monotonic())
        if token.isascii():
            for key in self.pending:
                if secrets.compare_digest(key, token):
                    return self.pending.pop(key)[1:]
        return None


def review_outcome(reason, state, domain=None, protected=frozenset(), coverage=None):
    if state == 'rate_limited':
        return 'limited'
    if reason != 'completed':
        return 'unknown'
    if state == 'repeated_root_responses_review_manually' and domain and (
            protected_scope(domain, protected) or service_check(domain)):
        return 'guarded'
    if state == 'repeated_root_responses_review_manually' and domain and coverage and coverage.warnings(domain):
        return 'overlap'
    return {'repeated_root_responses_review_manually': 'check',
            'repeated_difference_review_manually': 'keep'}.get(state, 'unknown')


def path_summary(comparisons):
    """Use only allowlisted observations. No IPs, redirect targets or raw exceptions."""
    if not comparisons or any(item.get('egress_distinct') is not True for item in comparisons):
        return 'Разделение выходов не подтверждено. Проверьте подключения.'

    def describe(index):
        observations = [item['observations'][index] for item in comparisons]
        challenges = sum(has_browser_challenge(item) for item in observations)
        if challenges:
            return f'сайт запросил проверку браузера в {challenges} из {len(observations)} замеров'
        statuses = [_statuses(item) for item in observations]
        success = sum(bool(values) and all(200 <= n < 300 for n in values) for values in statuses)
        if success == len(observations):
            return f'страница ответила успешно {success} из {len(observations)}'
        if all(statuses):
            codes = sorted({n for values in statuses for n in values})
            if len(codes) == 1:
                return f'HTTP {codes[0]} во всех замерах'
        if all(_first_outcome(o) == 'transport_error' for o in observations):
            return 'сбой соединения во всех замерах'
        if success:
            return f'успешных замеров {success} из {len(observations)}'
        return 'стабильный ответ не подтверждён'

    return 'Первый путь — ' + describe(0) + '. Второй — ' + describe(1) + '.'


def review_note(batch, name):
    state = batch['states'][name]
    if state == 'conflict':
        return 'В разных списках получены разные результаты. Повторите проверку.'
    if state == 'rate_limited':
        return 'Ограничение частоты запросов (HTTP 429). Не повторяйте проверку сразу.'
    if state == 'incomparable':
        return 'Замеры нельзя сопоставить. Проверьте адрес сайта и подключения.'
    info = batch.get('details', {}).get(name, {})
    if 'partial_note' in info:
        return f"Сохранено замеров — {info['sample_count']} из 3. Причина — {info['partial_note']}."
    return info.get('paths', '')


def maintenance_summary(batch, coverage=None, protected=frozenset(), *, part_number=None):
    """Render only recomputed outcomes, never a saved recommendation."""
    groups = {key: [] for key in ('check', 'guarded', 'overlap', 'keep', 'limited', 'unknown')}
    for domain, state in batch['states'].items():
        outcome = review_outcome(batch['reason'], state, domain, protected, coverage)
        groups[outcome].append(domain)
    advice = {
        'overlap': ('Сверить пересечения', 'Страница ответила по обоим путям, но есть связанные правила. Исключение через форму недоступно до устранения пересечений.'),
        'guarded': ('Сохранить маршрут', 'Страница ответила по обоим путям трижды. Исключение из VPN недоступно. Причина указана под каждым именем.'),
        'check': ('Проверить вручную', 'Страница ответила по обоим путям трижды. Перед исключением из VPN проверьте нужную функцию без него, например вход в игру или просмотр видео.'),
        'keep': ('Оставить в VPN', 'На первом пути сбой повторился, на втором страница отвечала. Если первый путь прямой, исключение из VPN может нарушить доступ.'),
        'limited': ('Проверить позже', 'Сайт попросил сократить частоту запросов. Повторите проверку позже.'),
        'unknown': ('Недостаточно данных', 'Оставьте записи в списке. Дождитесь полной серии со стабильными подключениями.')
    }
    heading = 'Итог проверки' if batch['reason'] == 'completed' else 'Промежуточный итог'
    parts = ['<section class="review-group"><h2>' + heading + ' · ' + escape(batch['source_group']) +
             '</h2><p><strong>Сканер не менял список VPN.</strong> В этой порции записей — ' +
             str(len(batch['states'])) + '. Результаты относятся к моменту проверки.</p>']
    if protected:
        parts.append('<p>Личная защита включена. Указано доменов — ' + str(len(protected)) +
                     '. Связанные правила защищены от исключения.</p>')
    def entry(name):
        warnings = coverage.warnings(name) if coverage else []
        note = review_note(batch, name)
        if note:
            warnings.insert(0, note)
        if protected_scope(name, protected):
            warnings.append('Личная защита. Оставьте это правило в VPN.')
        instruction = service_check(name)
        if instruction:
            warnings.append(instruction)
        label = '<li><code style="overflow-wrap:anywhere">' + escape(name) + '</code>'
        if warnings:
            label += '<br><small>' + escape(' '.join(warnings)) + '</small>'
        return label + '</li>'
    for key, names in groups.items():
        if not names:
            continue
        title, note = advice[key]
        anchor = f' id="part-{int(part_number)}-{key}"' if part_number is not None else ''
        parts.append('<details' + anchor + (' open' if key in ('check', 'guarded', 'overlap') else '') +
                     '><summary><strong>' + title + ' · ' + str(len(names)) +
                     '</strong></summary><p>' + note + '</p><ul>' +
                     ''.join(entry(name) for name in sorted(names)) + '</ul></details>')
    parts.append('</section>')
    return ''.join(parts)


def read_maintenance_report(path, now, data=None):
    """Re-evaluate saved comparisons; labels in the report do not prove recovery."""
    if data is None:
        data = json.loads(read_bounded_file(path, 2 * 1024 * 1024, require_stable=True).decode('utf-8-sig'))
    if (not isinstance(data, dict) or data.get('network_changes') is not False
            or data.get('automatically_approved') is not False
            or data.get('automatic_removal_allowed') is not False
            or data.get('actual_route_verified') is not False
            or data.get('snapshot_freshness_verified') is not False
            or data.get('reason') not in ('completed', 'time_limit', 'clock_changed', 'interrupted',
                                          'paths_unverified', 'probe_failures')
            or not isinstance(data.get('source_group'), str) or not 1 <= len(data['source_group']) <= 253
            or not isinstance(data.get('results'), list) or not 1 <= len(data['results']) <= 30):
        raise ValueError('invalid maintenance report')
    if (any(not isinstance(data.get(key), int) or isinstance(data[key], bool) or not 0 <= data[key] <= 30000
            for key in ('eligible_total', 'not_selected', 'skipped_special_or_invalid'))
            or data['eligible_total'] != len(data['results']) + data['not_selected']):
        raise ValueError('invalid maintenance counts')
    fingerprint = data.get('snapshot_fingerprint')
    if fingerprint is not None and (not isinstance(fingerprint, str) or not re.fullmatch(r'[0-9a-f]{64}', fingerprint)):
        raise ValueError('invalid snapshot fingerprint')
    offset, next_offset = data.get('window_offset'), data.get('next_offset')
    if offset is not None:
        if (not isinstance(offset, int) or isinstance(offset, bool) or not 0 <= offset <= data['eligible_total']
                or offset + len(data['results']) > data['eligible_total']):
            raise ValueError('invalid batch offset')
        expected = offset + len(data['results']) if offset + len(data['results']) < data['eligible_total'] else None
        if next_offset != expected or isinstance(next_offset, bool):
            raise ValueError('invalid next batch offset')
    elif next_offset is not None:
        raise ValueError('next batch offset without a window')
    spacing = data.get('spacing_seconds', 300)
    pair = data.get('interfaces')
    if type(spacing) is not int or not 300 <= spacing <= 600:
        raise ValueError('invalid comparison interval')
    if pair is not None and (not isinstance(pair, list) or len(pair) != 2 or pair[0] == pair[1]
                             or not all(isinstance(v, str) and re.fullmatch(r'[A-Za-z0-9_.-]{1,15}', v) for v in pair)):
        raise ValueError('invalid comparison interfaces')
    states, details = {}, {}
    all_samples_recorded = data['reason'] == 'completed'
    needs_repeat = 0
    for row in data['results']:
        if (not isinstance(row, dict) or 'error_type' not in row or 'comparisons' not in row
                or domain_name(row.get('domain')) != row['domain'] or row['domain'] in states):
            raise ValueError('invalid maintenance entry')
        error = row.get('error_type')
        comparisons = row.get('comparisons')
        if (error is not None and (not isinstance(error, str) or not 1 <= len(error) <= 80)) or not isinstance(comparisons, list) or len(comparisons) > 3:
            raise ValueError('invalid maintenance evidence')
        if error is not None or not comparisons or data['reason'] != 'completed':
            all_samples_recorded = False
            needs_repeat += 1
            limited = (error == 'RateLimited' and any(
                isinstance(item, dict) and item.get('domain') == row['domain']
                and isinstance(item.get('observations'), list) and any(
                    isinstance(obs, dict) and isinstance(obs.get('attempts'), list) and any(
                        isinstance(attempt, dict) and attempt.get('http_status') == 429
                        for attempt in obs['attempts']) for obs in item['observations']) for item in comparisons))
            states[row['domain']] = 'rate_limited' if limited else 'incomplete'
            if not limited:
                if error == 'TimeoutExpired':
                    note = 'истекло время всего сравнения'
                elif error == 'TargetResolutionFailed':
                    note = 'системный DNS не дал пригодного IPv4-адреса сайта'
                elif error == 'ExitResolutionFailed':
                    note = 'системный DNS не дал адреса сервису проверки выходов'
                elif error is not None:
                    note = 'проверка завершилась ошибкой'
                elif not comparisons:
                    note = 'нет сохранённых сравнений'
                elif data['reason'] == 'paths_unverified':
                    note = 'порция требует повторной проверки из-за смены или потери выхода'
                else:
                    note = 'порция пока не завершена'
                details[row['domain']] = {'partial_note': note, 'sample_count': len(comparisons)}
            continue
        if len(comparisons) != 3:
            all_samples_recorded = False
        series = {'network_changes': False, 'automatically_approved': False, 'error_type': None,
                  'review': {'network_changes': False, 'automatically_approved': False,
                             'blocking_confirmed': False}, 'comparisons': comparisons}
        try:
            review = assess_recovery(series, now, spacing_seconds=spacing)
            observed_pair = [obs['interface'] for obs in comparisons[0]['observations']]
            if pair is None:
                pair = observed_pair
            if pair != observed_pair:
                raise ValueError('comparison interfaces differ from report')
        except (ValueError, TypeError, OverflowError):
            states[row['domain']] = 'incomparable'
            all_samples_recorded = False
            needs_repeat += 1
            continue
        if review['domain'] != row['domain']:
            raise ValueError('maintenance evidence domain changed')
        states[row['domain']] = review['state']
        if review['series_reviewable'] is not True:
            all_samples_recorded = False
            needs_repeat += 1
        details[row['domain']] = {'sample_count': review['sample_count'],
                                  'paths': path_summary(comparisons),
                                  'first_started_at': review['first_started_at'],
                                  'last_started_at': review['last_started_at']}
    return {'source_group': data['source_group'], 'reason': data['reason'], 'states': states,
            'checkpoint_round': checkpoint_round(data),
            'not_selected': data['not_selected'], 'skipped_special_or_invalid': data['skipped_special_or_invalid'],
            'next_offset': next_offset if all_samples_recorded else None, 'details': details,
            'recorded_count': sum(len(row['comparisons']) for row in data['results']),
            'snapshot_fingerprint': fingerprint, 'needs_repeat': needs_repeat}


def read_dns_answers(path):
    data = json.loads(read_bounded_file(path, 65536).decode('utf-8-sig'))
    if (not isinstance(data, dict) or data.get('network_changes') is not False
            or data.get('automatic_route_change') is not False
            or domain_name(data.get('domain')) != data['domain']
            or not isinstance(data.get('created_at'), str) or len(data['created_at']) > 40
            or not isinstance(data.get('results'), list) or len(data['results']) != 2):
        raise ValueError('invalid DNS answer comparison')
    qtype = data.get('question_type', 'A')
    if qtype not in ('A', 'AAAA'):
        raise ValueError('invalid DNS question type')
    for item in data['results']:
        if not isinstance(item, dict) or not isinstance(item.get('resolver'), str):
            raise ValueError('invalid resolver')
        resolver = ipaddress.ip_address(item['resolver'])
        if resolver.version != 4 or resolver.is_unspecified or resolver.is_multicast:
            raise ValueError('invalid resolver')
        if 'error' in item:
            if not isinstance(item['error'], str) or len(item['error']) > 80:
                raise ValueError('invalid DNS error')
        else:
            result = item.get('result')
            if (not isinstance(result, dict) or not isinstance(result.get('rcode'), int) or isinstance(result['rcode'], bool)
                    or not 0 <= result['rcode'] <= 15 or not isinstance(result.get('truncated'), bool)
                    or not isinstance(result.get('addresses'), list) or len(result['addresses']) > 128):
                raise ValueError('invalid DNS answers')
            if any(not isinstance(address, str) or ipaddress.ip_address(address).version != (4 if qtype == 'A' else 6)
                   for address in result['addresses']):
                raise ValueError('invalid DNS address')
            if result['truncated'] and result['addresses']:
                raise ValueError('truncated response cannot include parsed addresses')
            if result['rcode'] != 0 and result['addresses']:
                raise ValueError('DNS error response cannot include usable addresses')
    return data


def read_connection_hint(path):
    data = json.loads(read_bounded_file(path, 65536).decode('utf-8-sig'))
    if (not isinstance(data, dict) or data.get('network_changes') is not False
            or data.get('actual_egress_verified') is not False
            or data.get('snapshot_time_verified', False) is not False
            or not isinstance(data.get('matched_by_translation'), dict)
            or not 1 <= len(data['matched_by_translation']) <= 8):
        raise ValueError('invalid connection hint')
    created = data.get('created_at')
    if created is not None and (not isinstance(created, str) or not 1 <= len(created) <= 40):
        raise ValueError('invalid connection hint timestamp')
    if created is not None:
        try:
            timestamp = datetime.fromisoformat(created)
            if timestamp.tzinfo is None or timestamp.utcoffset() is None:
                raise ValueError('timezone required')
        except ValueError as exc:
            raise ValueError('invalid connection hint timestamp') from exc
    for label, item in data['matched_by_translation'].items():
        if (not isinstance(label, str) or not re.fullmatch(r'[A-Za-z0-9_.-]{1,15}', label)
                or not isinstance(item, dict) or set(item) != {'flows', 'reply_bytes_lifetime'}):
            raise ValueError('invalid connection hint label or counters')
        try:
            ipaddress.ip_address(label)
        except ValueError:
            pass
        else:
            raise ValueError('IP address cannot be a label')
        for key in ('flows', 'reply_bytes_lifetime'):
            value = item[key]
            if not isinstance(value, int) or isinstance(value, bool) or not 0 <= value <= 2**80:
                raise ValueError('invalid connection hint counter')
    for key in ('unmatched_flows', 'ambiguous_flows', 'malformed_entries'):
        value = data.get(key)
        if not isinstance(value, int) or isinstance(value, bool) or not 0 <= value <= 1000000:
            raise ValueError('invalid connection hint count')
    return data


def read_connection_delta(path):
    data = json.loads(read_bounded_file(path, 65536, require_stable=True).decode('utf-8-sig'))
    if not isinstance(data, dict) or data.get('network_changes') is not False:
        raise ValueError('invalid connection delta')
    seconds = data.get('interval_seconds_supplied')
    if isinstance(seconds, bool) or not isinstance(seconds, (int, float)) or not math.isfinite(seconds) or not 0 < seconds <= 600:
        raise ValueError('invalid interval')
    values, rates = data.get('matched_reply_bytes'), data.get('matched_reply_bits_per_second')
    matched = data.get('matched_flows')
    if (not isinstance(values, dict) or not isinstance(rates, dict) or not isinstance(matched, dict)
            or not 1 <= len(values) <= 8 or values.keys() != rates.keys() or values.keys() != matched.keys()):
        raise ValueError('invalid rates')
    for label, amount in values.items():
        if not isinstance(label, str) or not re.fullmatch(r'[A-Za-z0-9_.-]{1,15}', label):
            raise ValueError('invalid label')
        try:
            ipaddress.ip_address(label)
        except ValueError:
            pass
        else:
            raise ValueError('IP address cannot be a label')
        rate = rates[label]
        count = matched[label]
        if (type(amount) is not int or not 0 <= amount <= 2**80 or type(rate) is not int
                or type(count) is not int or not 0 <= count <= 100000
                or (count == 0 and amount != 0) or rate != round(amount * 8 / seconds)):
            raise ValueError('inconsistent rate')
    for key in ('new_flows', 'ended_flows', 'counter_decreases', 'unclassified_matched_flows'):
        if type(data.get(key)) is not int or not 0 <= data[key] <= 100000:
            raise ValueError('invalid count')
    if (not isinstance(data.get('malformed_lines'), list) or len(data['malformed_lines']) != 2 or
            any(type(n) is not int or not 0 <= n <= 100000 for n in data['malformed_lines'])):
        raise ValueError('invalid malformed count')
    return data


def deferred_message(reason):
    return {
        'dns_difference': 'DNS давал разные ответы. Сначала проверьте доступ с защищённым DNS по прямому подключению. Затем повторите сравнение.',
        'dns_incomplete': 'Для сверки IPv4 нужен отчёт типа A с публичным адресом на обоих подключениях. Повторите сравнение DNS.',
        'dns_interfaces': 'Сравнение DNS относится к другим подключениям. Проверьте выбранные интерфейсы.',
        'dns_expired': 'Сравнение DNS устарело. Повторите проверку имени.',
        'context': 'Проверьте метку сети и наличие контрольной серии.',
        'incomplete': 'Нужны три завершённые пары замеров сайта и контрольного адреса.',
        'domain': 'Замеры относятся к другому домену. Проверьте выбранное имя.',
        'interfaces': 'Сверьте имена и порядок интерфейсов в панели и в отчёте.',
        'expired': 'Замеры устарели или часы устройств расходятся. Проверьте время и повторите серию.',
        'exits': 'Не подтверждены разные выходы в интернет. Проверьте VPN и разделение маршрутов.',
        'first_interface_responded': 'При последней проверке сайт ответил по первому пути. Оставьте маршрут без изменений.',
        'insufficient_target_evidence': 'Нет трёх сопоставимых отказов с интервалами от пяти минут.',
        'control_unhealthy': 'Контрольный сайт тоже дал сбой. Проверьте сеть и повторите серию позже.',
        'invalid_control_time': 'Проверьте время на устройстве, которое записало контрольные замеры.',
        'missing_paired_controls': 'Контрольная проверка должна проходить в пределах двух минут от каждой основной.',
        'http_policy_review': 'Сайт вернул HTTP 403 или 451. Причину отказа нужно проверить вручную.',
        'sensitive_scope_review': 'Игровой сервис или общая платформа требуют отдельной проверки назначения домена.',
        'history': 'В журнале есть признаки восстановления, общего сбоя или неоднозначные результаты.',
    }.get(reason, 'Проверьте исходные файлы, журнал наблюдений и пересечения с действующими правилами.')


def _reference_failure(data):
    """Choose only fixed labels, without copying private report fields to HTML."""
    series = data.get('control_series')
    items = series.get('comparisons') if isinstance(series, dict) else None
    if not isinstance(items, list) or not items or not isinstance(items[-1], dict):
        return 'ControlUnavailable'
    last = items[-1]
    paths = last.get('observations')
    if not isinstance(paths, list) or len(paths) != 2 or not all(isinstance(p, dict) for p in paths):
        return 'ControlUnavailable'
    codes = [a.get('http_status') for p in paths if isinstance(p.get('attempts'), list)
             for a in p['attempts'] if isinstance(a, dict) and type(a.get('http_status')) is int]
    if 429 in codes:
        return 'control_rate_limit'
    if last.get('egress_distinct') is not True or any(
            p.get('error') is not None or p.get('egress_stable') is not True for p in paths):
        return 'control_paths'
    if any(500 <= code <= 599 for code in codes):
        return 'control_server'
    if any(code in (403, 451) for code in codes):
        return 'control_denied'
    return 'ControlUnavailable'


def read_confirmation(path):
    data = json.loads(read_bounded_file(path, 65536, require_stable=True).decode('utf-8-sig'))
    raw_series = isinstance(data, dict) and 'review' in data
    if raw_series:
        if (data.get('network_changes') is not False or data.get('automatically_approved') is not False
                or 'error_type' not in data
                or not isinstance(data.get('comparisons'), list) or len(data['comparisons']) > 20):
            raise ValueError('invalid confirmation run')
        context = data.get('context_label')
        if context is not None and (not isinstance(context, str) or not re.fullmatch(r'[A-Za-z0-9_-]{1,32}', context)):
            raise ValueError('invalid network context label')
        error = data.get('error_type')
        if error is not None:
            if not isinstance(error, str) or not 1 <= len(error) <= 80 or data['review'] is not None:
                raise ValueError('invalid incomplete confirmation run')
            known = ('IncomparableComparisons', 'TimeoutExpired', 'monotonic_clock_changed', 'OSError', 'ValueError',
                     'TargetResolutionFailed', 'ExitResolutionFailed',
                     'ControlUnavailable', 'incompatible_control')
            reason = _reference_failure(data) if error == 'ControlUnavailable' else error if error in known else 'other'
            return {'run_incomplete': True, 'reason': reason}
        if (not isinstance(data['review'], dict)
                or data['review'].get('network_changes') is not False
                or data['review'].get('automatically_approved') is not False
                or data['review'].get('blocking_confirmed') is not False
                or data['review'].get('target_route_verified', False) is not False
                or data['review'].get('service_content_verified', False) is not False
                or data['review'].get('same_network_verified', False) is not False
                or data['review'].get('first_is_direct_verified', False) is not False):
            raise ValueError('incomplete confirmation run')
        review = data['review']
        now = datetime.now(timezone.utc).isoformat()
        from control_review import paired_context
        evidence_context = paired_context(data, now)
        data = evaluate_confirmation(data['comparisons'], review.get('minimum_gap_seconds'),
                                     now, review.get('max_age_seconds'))
        data.update(evidence_context)
        data['context_label'] = context
    elif isinstance(data, dict):
        data.pop('control_state', None)
        data.pop('references', None)
        data.pop('persistence_hint', None)
        data.pop('context_label', None)  # A summary alone cannot bind a series to a context.
    states = ('first_interface_root_responded_latest', 'repeated_difference_manual_review',
              'waiting_for_spacing', 'inconclusive', 'inconclusive_future_timestamp', 'stale_history')
    if (not isinstance(data, dict) or data.get('state') not in states
            or data.get('network_changes') is not False or data.get('automatically_approved') is not False
            or data.get('blocking_confirmed') is not False
            or data.get('target_route_verified', False) is not False
            or data.get('service_content_verified', False) is not False
            or data.get('same_network_verified', False) is not False
            or data.get('first_is_direct_verified', False) is not False
            or domain_name(data.get('domain')) != data['domain']):
        raise ValueError('invalid confirmation review')
    failure_kind = data.get('failure_kind')
    if failure_kind is not None and failure_kind not in ('http_denied', 'transport_error'):
        raise ValueError('invalid failure kind')
    if failure_kind is not None and data['state'] not in ('waiting_for_spacing', 'repeated_difference_manual_review'):
        raise ValueError('failure kind contradicts confirmation state')
    target_address = data.get('target_address')
    if target_address is not None:
        if not isinstance(target_address, str):
            raise ValueError('invalid confirmation target')
        address = ipaddress.ip_address(target_address)
        if address.version != 4 or not address.is_global or address.is_multicast:
            raise ValueError('invalid confirmation target')
    for key in ('first_interface', 'second_interface'):
        if not isinstance(data.get(key), str) or not re.fullmatch(r'[A-Za-z0-9_.-]{1,15}', data[key]):
            raise ValueError('invalid interface label')
    if data['first_interface'] == data['second_interface']:
        raise ValueError('duplicate interface label')
    for key, upper in (('comparison_count', 100), ('minimum_gap_seconds', 86400), ('max_age_seconds', 604800)):
        value = data.get(key)
        if not isinstance(value, int) or isinstance(value, bool) or not 1 <= value <= upper:
            raise ValueError('invalid confirmation count or interval')
    if data['max_age_seconds'] < data['minimum_gap_seconds']:
        raise ValueError('maximum age must allow the requested spacing')
    timestamps = []
    for key in ('earliest_started_at', 'latest_started_at'):
        value = data.get(key)
        if not isinstance(value, str) or len(value) > 40:
            raise ValueError('invalid timestamp')
        parsed = datetime.fromisoformat(value)
        if parsed.tzinfo is None or parsed.utcoffset() is None:
            raise ValueError('timestamp needs a timezone')
        timestamps.append(parsed)
    try:
        if timestamps[0] > timestamps[1]:
            raise ValueError('timestamps out of order')
        last_success = data.get('last_first_interface_root_2xx_at')
        if last_success is not None:
            if not isinstance(last_success, str) or not 1 <= len(last_success) <= 40:
                raise ValueError('invalid last response timestamp')
            parsed_success = datetime.fromisoformat(last_success)
            if (parsed_success.tzinfo is None or parsed_success.utcoffset() is None
                    or not timestamps[0] <= parsed_success <= timestamps[1]):
                raise ValueError('invalid last response timestamp')
        if (data['state'] == 'repeated_difference_manual_review' and
                (data['comparison_count'] < 2 or
                 (timestamps[1] - timestamps[0]).total_seconds() < data['minimum_gap_seconds'])):
            raise ValueError('repeated comparison has insufficient spacing')
        now = datetime.now(timezone.utc)
        latest_age = (now - timestamps[1]).total_seconds()
        oldest_age = (now - timestamps[0]).total_seconds()
        next_time = timestamps[1] + timedelta(seconds=data['minimum_gap_seconds'])
        next_check = (next_time.isoformat()
                      if next_time <= timestamps[0] + timedelta(seconds=data['max_age_seconds']) else None)
    except OverflowError as exc:
        raise ValueError('invalid timestamp range') from exc
    data['display_stale'] = (latest_age < 0 or latest_age > data['max_age_seconds'] or
                             (data['state'] != 'first_interface_root_responded_latest' and oldest_age > data['max_age_seconds']))
    data['display_next_check'] = next_check if data['state'] == 'waiting_for_spacing' and not data['display_stale'] else None
    evidence = data.get('evidence')
    if evidence is not None:
        if not isinstance(evidence, list) or len(evidence) != data['comparison_count'] or len(evidence) > 100:
            raise ValueError('invalid confirmation evidence')
        observed_times = []
        for item in evidence:
            if (not isinstance(item, dict) or not {'started_at', 'first_outcome', 'second_statuses', 'egress_distinct'} <= set(item)
                    or not set(item) <= {'started_at', 'first_outcome', 'first_error_types', 'first_statuses', 'second_statuses', 'egress_distinct'}
                    or item['first_outcome'] not in ('root_2xx', 'http_denied', 'transport_error', 'unknown')
                    or item['egress_distinct'] is not None and type(item['egress_distinct']) is not bool):
                raise ValueError('invalid confirmation evidence')
            errors = item.get('first_error_types', [])
            if (not isinstance(errors, list) or len(errors) > len(VISIBLE_ERRORS)
                    or any(not isinstance(error, str) or error not in VISIBLE_ERRORS for error in errors)
                    or len(set(errors)) != len(errors) or (errors and item['first_outcome'] not in ('transport_error', 'unknown'))):
                raise ValueError('invalid first-interface errors')
            statuses = item['second_statuses']
            if (statuses is not None and (not isinstance(statuses, list) or not 1 <= len(statuses) <= 3
                    or any(not isinstance(status, int) or isinstance(status, bool) or not 100 <= status <= 599 for status in statuses))):
                raise ValueError('invalid confirmation status')
            first_statuses = item.get('first_statuses')
            if (first_statuses is not None and (not isinstance(first_statuses, list) or not 1 <= len(first_statuses) <= 3
                    or any(not isinstance(status, int) or isinstance(status, bool) or not 100 <= status <= 599 for status in first_statuses))):
                raise ValueError('invalid first-interface status')
            if first_statuses is not None and (
                    item['first_outcome'] == 'transport_error'
                    or item['first_outcome'] == 'root_2xx' and any(not 200 <= status < 300 for status in first_statuses)
                    or item['first_outcome'] == 'http_denied' and any(status not in (403, 451) for status in first_statuses)):
                raise ValueError('first-interface status contradicts outcome')
            value = item['started_at']
            if not isinstance(value, str) or not 1 <= len(value) <= 40:
                raise ValueError('invalid evidence timestamp')
            observed = datetime.fromisoformat(value)
            if observed.tzinfo is None or observed.utcoffset() is None:
                raise ValueError('evidence timestamp needs timezone')
            observed_times.append(observed)
        try:
            if (observed_times != sorted(set(observed_times)) or observed_times[0] != timestamps[0]
                    or observed_times[-1] != timestamps[1]):
                raise ValueError('inconsistent evidence timestamps')
        except OverflowError as exc:
            raise ValueError('invalid evidence timestamp range') from exc
        if data['state'] == 'first_interface_root_responded_latest' and evidence[-1]['first_outcome'] != 'root_2xx':
            raise ValueError('latest response contradicts evidence')
        if data['state'] in ('waiting_for_spacing', 'repeated_difference_manual_review'):
            kinds = {item['first_outcome'] for item in evidence}
            if (len(kinds) != 1 or not kinds <= {'http_denied', 'transport_error'}
                    or any(item['egress_distinct'] is not True or not item['second_statuses']
                           or any(not 200 <= status < 300 for status in item['second_statuses']) for item in evidence)
                    or data.get('failure_kind') is not None and data['failure_kind'] not in kinds):
                raise ValueError('confirmation state contradicts evidence')
        success = next((item['started_at'] for item in reversed(evidence) if item['first_outcome'] == 'root_2xx'), None)
        if data.get('last_first_interface_root_2xx_at') != success:
            raise ValueError('last successful response contradicts evidence')
    data['evidence_unavailable'] = evidence is None or not raw_series
    if data['evidence_unavailable']:
        data['display_next_check'] = None
    return data


def read_recent_events(path, limit=MAX_LOG_LINES):
    with open_regular_file(path) as source:
        source.seek(0, 2)
        end = source.tell()
        start = max(0, end - MAX_LOG_TAIL_BYTES)
        source.seek(start)
        data = source.read(MAX_LOG_TAIL_BYTES)
    lines = data.decode("utf-8", errors="replace").splitlines()
    if start and lines:
        lines = lines[1:]
    return [line[:MAX_LOG_LINE_CHARS] for line in lines[-limit:]]


def restore_preview(before_path, after_path, result_path, fingerprint):
    from manual_apply import restore_plan
    title = '<h2>Возврат одной записи</h2>'
    try:
        before, current = load_snapshot(before_path), load_snapshot(after_path)
        if (snapshot_fingerprint(current) != fingerprint or snapshot_source(before) != 'rc'
                or snapshot_source(current) != 'rc' or not timestamps_ordered(before, current)):
            raise ValueError('incompatible snapshots')
        receipt = read_receipt(result_path, removal=True)
        plan = restore_plan(before, current, receipt, receipt['group'], receipt['interface'], receipt['domain'])
    except RuleConflict:
        return title + '<p>Есть пересекающееся правило. Проверьте списки и исключения вручную.</p>'
    except CapacityError:
        return title + '<p>В списке нет свободного места для возврата записи.</p>'
    except (OSError, ValueError, UnicodeError, TypeError, RecursionError, OverflowError):
        return title + '<p>Возврат недоступен. Проверьте квитанцию, снимки, маршрут и наличие записи.</p>'
    later = ('<p>После удаления были другие изменения. Они сохранятся при возврате этой строки.</p>'
             if plan['other_dns_edits'] else '')
    return (title + '<p>Предпросмотр по файлам. В список <code>' + escape(plan['group']) +
            '</code> можно вернуть <code>' + escape(plan['domain']) + '</code> через <code>' +
            escape(plan['interface']) + '</code>. Записей после возврата — ' + str(plan['rows_used'] + 1) +
            '.</p>' + later + '<p>Перед возвратом сверьте код текущих правил на роутере. '
            'Изменений не было.</p><code style="overflow-wrap:anywhere">' +
            plan['dns_configuration_revision'] + '</code>')


def undo_preview(before_path, after_path, result_path, fingerprint):
    try:
        before = load_snapshot(before_path)
        after = load_snapshot(after_path)
        receipt = read_receipt(result_path)
        if (snapshot_fingerprint(after) != fingerprint or snapshot_source(before) != 'rc'
                or snapshot_source(after) != 'rc' or not timestamps_ordered(before, after)):
            raise ValueError('incompatible snapshots')
        plan = undo_plan(before, after, receipt, receipt['group'], receipt['interface'], receipt['domain'])
    except (OSError, ValueError, UnicodeError, TypeError, RecursionError, OverflowError):
        return ('<h2>Проверка отката</h2><p>Квитанция и снимки не прошли сверку. '
                'Проверьте источник, время, состав списков и результат добавления. Удаление не предлагается.</p>')
    return ('<h2>Проверка отката</h2><p>По сохранённым данным добавлено только '
            '<code>' + escape(plan['domain']) + '</code> в группу <code>' + escape(plan['group']) +
            '</code> через <code>' + escape(plan['interface']) + '</code>. При отмене останется строк: ' +
            str(plan['rows_used'] - 1) + '.</p><p>Это предварительная сверка файлов. Подлинность квитанции '
            'и состояние роутера не проверены. Перед удалением нужна повторная сверка на устройстве.</p>')


def progress_bar(label, recorded, total):
    """Display saved coverage only. A missing result may require manual review."""
    if type(recorded) is not int or type(total) is not int or not 0 <= recorded <= total:
        raise ValueError('invalid progress counts')
    if total == 0:
        return '<p>Нет подходящих записей для проверки.</p>'
    percent = recorded * 100 // total
    return ('<div class="coverage"><label>' + escape(label) + ' · <strong>' + str(percent) +
            '%</strong><progress style="display:block;width:100%;height:1rem;accent-color:#58cfbc" value="' +
            str(recorded) + '" max="' + str(total) + '">' + str(recorded) + ' из ' + str(total) +
            '</progress></label></div>')


def configuration_status(path, now):
    """Render a local advisory only. The writer always rechecks the router independently."""
    heading = '<h2>Настройки после перезагрузки</h2>'
    areas = {'dns': 'служба DNS', 'lists': 'списки доменов', 'other': 'другие настройки',
             'order': 'порядок разделов'}
    messages = {'match': 'При проверке текущие и загрузочные настройки совпали.',
                'different': 'Обнаружены различия. После перезагрузки часть настроек может измениться.',
                'unavailable': 'Не удалось прочитать обе конфигурации. Проверьте поддержку команд на роутере.',
                'unstable': 'Во время чтения настройки менялись. Повторите проверку позже.'}
    try:
        raw = read_bounded_file(path, 1024, require_stable=True)
        data = json.loads(raw.decode('ascii'), object_pairs_hook=unique_fields)
        if (not isinstance(data, dict) or set(data) != {'version', 'created_at', 'configuration', 'sections', 'network_changes'}
                or type(data['version']) is not int or data['version'] != 1 or data['network_changes'] is not False):
            raise ValueError()
        state, sections = data['configuration'], data['sections']
        if (state not in messages or not isinstance(sections, list) or len(sections) != len(set(sections))
                or any(name not in areas for name in sections) or bool(sections) != (state == 'different')
                or 'order' in sections and len(sections) != 1):
            raise ValueError()
        stamp = datetime.fromisoformat(data['created_at'])
        if stamp.tzinfo != timezone.utc or not 0 <= (now - stamp).total_seconds() <= 900:
            return heading + '<p>Проверьте время и повторите сверку. Для панели нужен отчёт за последние 15 минут.</p>'
        note = messages[state]
        if sections:
            note += ' Где проверить — ' + ', '.join(areas[key] for key in sections) + '. Не сохраняйте чужие правки.'
        return (heading + '<p>' + note + '</p><small>Проверено ' + stamp.strftime('%Y-%m-%d %H:%M UTC') +
                '. Сохранённый отчёт не разрешает запись. Перед изменением сканер сверит настройки заново.</small>')
    except (OSError, KeyError, TypeError, ValueError, AttributeError, RecursionError, OverflowError):
        return heading + '<p>Не удалось проверить отчёт. Получите новую сводку на роутере.</p>'


def queue_activity(data, updated):
    """Display bounded counts only. Earlier queue files have neither field."""
    text = ''
    if 'started' in data or 'mode' in data:
        started = datetime.fromisoformat(data['started'])
        mode = {'manual': 'Ручной запуск', 'scheduled': 'Запуск по расписанию'}[data['mode']]
        if started.utcoffset() is None:
            raise ValueError('missing timezone')
        text = '<p>' + mode + ' · ' + started.astimezone(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')
        if updated >= started:
            hours, minutes = divmod(int((updated - started).total_seconds() // 60), 60)
            text += f' · до последней записи прошло {hours} ч {minutes} мин'
        text += '.</p>'
    if 'sample' not in data:
        return text
    sample = data['sample']
    if (data['state'] != 'checking' or not data['batch'] or not isinstance(sample, dict)
            or any(type(sample[k]) is not int for k in ('round', 'count', 'recorded', 'failed'))
            or type(sample.get('between', False)) is not bool
            or not 1 <= sample['round'] <= (2 if sample.get('between') else 3)
            or not 1 <= sample['count'] <= min(MAX_DOMAINS, data['rows'] - data['completed'])
            or not 0 <= sample['recorded'] <= sample['round'] * sample['count']
            or not 0 <= sample['failed'] <= sample['count']):
        raise ValueError('invalid current round')
    text += (f"<p>Раунд {sample['round']} из 3 · в этой части {sample['count']} записей. "
             f"Получено сравнений с начала части — {sample['recorded']}. "
             f"Записей с ошибкой или отсрочкой — {sample['failed']}.</p>")
    if sample.get('between'):
        text += ('<p>Раунд завершён. До следующей проверки того же домена сканер выдерживает '
                 'интервал не меньше пяти минут. В это время счётчики могут не меняться.</p>')
    return text


def queue_status(path, fingerprint, now, *, allow_summary=False, expected_scope=None):
    """Render the most recent saved milestone without claiming the worker is alive."""
    labels = {'checking': 'Начата проверка части списка', 'reports_complete': 'Проверка завершена',
              'stopped': 'Проверка остановлена', 'interrupted': 'Проверка прервана',
              'time_limit': 'Время проверки истекло', 'paths_unverified': 'Не удалось различить подключения',
              'review_required': 'Проверьте результаты вручную', 'snapshot_changed': 'Снимок изменился',
              'archive_full': 'Перенесите старые отчёты в архив', 'low_disk_space': 'Недостаточно места',
              'probe_failures': 'Несколько проверок подряд не удались', 'clock_changed': 'Изменилось время',
              'protection_changed': 'Изменилась личная защита. Обновите сводку из сохранённых частей',
              'failed': 'Ошибка проверки'}
    try:
        raw = read_bounded_file(path, 1024, require_stable=True)
        data = json.loads(raw.decode('ascii'), object_pairs_hook=unique_fields)
        if (not isinstance(data, dict) or type(data['version']) is not int or data['version'] != 1
                or data['snapshot'] != fingerprint or not re.fullmatch('[a-f0-9]{64}', data['digest'])
                or any(type(data[k]) is not int for k in ('batch', 'total', 'completed', 'rows'))
                or not 1 <= data['total'] <= 32 or not 0 <= data['batch'] <= data['total']
                or not data['total'] <= data['rows'] <= data['total'] * 30
                or not 0 <= data['completed'] <= data['rows'] or type(data['summary']) is not bool
                or data['state'] == 'reports_complete' and
                (data['completed'] != data['rows'] or not data['summary'] or data['batch'] != data['total'])):
            raise ValueError('invalid progress')
        if expected_scope is not None and data.get('scope') != expected_scope:
            return '<p>Нет записей для выбранных списков и подключений. Другие отчёты сохранены отдельно.</p>'
        updated = datetime.fromisoformat(data['updated'])
        age = (now - updated).total_seconds()
        if age < 0:
            raise ValueError('future progress')
        details = queue_activity(data, updated)
        if 'folder' in data:
            folder = data['folder']
            if not re.fullmatch(r'audit-[a-zA-Z0-9_-]{1,64}', folder) or type(data.get('checkpoint')) is not bool:
                raise ValueError('invalid audit folder')
            details += '<p>Папка проверки · <code>' + folder + '</code></p>'
            if (allow_summary and data['state'] == 'reports_complete' and data['checkpoint']
                    and age <= 86400 and re.fullmatch('[a-f0-9]{64}', data.get('manifest', ''))):
                details += ('<p><a href="/queue-report/' + hashlib.sha256(raw).hexdigest() +
                            '">Скачать сводку всей очереди</a> · файл содержит проверенные домены.</p>'
                            '<p><a href="/queue-decisions/' + hashlib.sha256(raw).hexdigest() +
                            '/1">Отметить решения по частям</a> · без изменения маршрутов.</p>')
            if 'saved_round' in data:
                if (type(data['saved_round']) is not int or data['saved_round'] not in (1, 2)
                        or not data['checkpoint'] or data['state'] not in ('checking', 'failed')):
                    raise ValueError('invalid saved round')
                details += '<p>В текущей части сохранено раундов — ' + str(data['saved_round']) + ' из 3.</p>'
            if 'limited' in data:
                if type(data['limited']) is not int or not 1 <= data['limited'] <= data['rows']:
                    raise ValueError('invalid rate limit count')
                details += ('<p>Ограничили частоту запросов — ' + str(data['limited']) +
                            ' разных доменов. Повторные запросы к ним в этой очереди пропущены.</p>')
            if data['state'] == 'paths_unverified' and data.get('cooldown_required'):
                details += ('<p>Помимо сбоя подключения получено ограничение частоты запросов. '
                            'Отложите проверку, не повторяйте её сразу.</p>')
            elif data['checkpoint'] and data['state'] == 'paths_unverified':
                details += ('<p>Проверьте прямой выход и VPN. После восстановления запросите предпросмотр '
                            '<code>--now --resume ' + folder + '</code>. Сбойную часть нужно проверить с начала. '
                            'Предыдущие завершённые части можно сохранить, пока данные актуальны.</p>')
            if data['checkpoint'] and data['state'] in ('stopped', 'interrupted', 'time_limit', 'failed'):
                details += ('<p>Часть данных сохранена. Чтобы проверить возможность продолжения, '
                            'добавьте к исходной команде предпросмотра без запуска '
                            '<code>--now --resume ' + folder + '</code>. Если данные устарели, начните заново.</p>')
        title = labels[data['state']]
        if data['state'] == 'checking' and age > 1500:
            title = 'Давно нет обновлений. Проверьте, продолжается ли проверка'
        return ('<h2>Очередь проверок</h2><p>' + title + ' · часть ' + str(data['batch']) +
                ' из ' + str(data['total']) + '</p>' +
                progress_bar('Записей в завершённых частях', data['completed'], data['rows']) +
                '<p>Последняя запись в журнале · ' + updated.astimezone(timezone.utc).strftime('%Y-%m-%d %H:%M UTC') +
                '. Обновите страницу для сверки.' + (' Итог сохранён в report.html.' if data['summary'] else '') + '</p>' + details)
    except (OSError, KeyError, TypeError, ValueError, OverflowError, RecursionError):
        return '<p>Нет данных об очереди для этого снимка.</p>'


def sequence_preview(inventory_path, group_names, paths):
    """Read the report chain once before serving, outside the control request loop."""
    checked_at = datetime.now(timezone.utc)
    result = sequence_progress(load_snapshot(inventory_path), group_names, read_sequence_reports(paths), checked_at)
    labels = {'next_batch': 'Следующая порция', 'resume_batch': 'Продолжить прерванную порцию',
              'restart_batch': 'Проверьте разделение маршрутов и начните порцию заново',
              'review_required': 'Сначала проверить ошибки вручную',
              'reports_complete': 'Все порции представлены сопоставимыми отчётами',
              'no_eligible_domains': 'Нет подходящих имён'}
    batch = result['current_batch']
    detail = (' · группа <code>' + escape(batch['group']) + '</code>, смещение ' +
              str(batch['offset']) + ', имён ' + str(batch['count'])) if batch else ''
    html = ('<h2>Очередь выбранных групп</h2><p>На момент запуска панели ' +
            checked_at.isoformat(timespec='seconds') + ' проверено порций по отчётам: ' +
            str(result['completed_batches']) + ' из ' + str(len(result['batches'])) +
            '.</p>' + progress_bar('Завершённые порции', result['completed_batches'], len(result['batches'])) +
            (progress_bar('Записи в завершённых порциях', result['completed_rows'], result['total_rows']) +
             '<p>Зачтено записей ' + str(result['completed_rows']) + ' из ' + str(result['total_rows']) +
             '. Осталось ' + str(result['remaining_rows']) + '. Повторы между группами считаются отдельно (' +
             str(result['duplicate_rows']) + ').</p>' if result['total_rows'] else '') +
            '<p>' + labels[result['sequence_state']] + detail +
            '.</p><p>Новые отчёты появятся после перезапуска панели. Удаление не разрешено.</p>')
    return result['snapshot_fingerprint'], html


class Dashboard(HTTPServer):
    def __init__(self, queue_path, port=0, log_path=None, observer_pid=None, queue_from_log=False, refresh_seconds=0, comparison_dir=None, inventory_path=None, inventory_full_path=None, dns_result_path=None, dns_answers_path=None, control_dir=None, inventory_before_path=None, connection_hint_path=None, confirmation_path=None, managed_declaration_path=None, maintenance_report_path=None, dns_overlap_paths=None, dns_overlap_resolver=None, connection_delta_path=None, fqdn_runtime_path=None, maintenance_stop_file=None):
        self.queue_path = Path(queue_path)
        self.queue_from_log = queue_from_log
        self.comparison_dir = Path(comparison_dir) if comparison_dir is not None else None
        self.inventory_path = Path(inventory_path) if inventory_path is not None else None
        self.inventory_full_path = Path(inventory_full_path) if inventory_full_path is not None else None
        self.inventory_before_path = Path(inventory_before_path) if inventory_before_path is not None else None
        self.dns_result_path = Path(dns_result_path) if dns_result_path is not None else None
        self.dns_answers_path = Path(dns_answers_path) if dns_answers_path is not None else None
        self.dns_overlap_paths = dns_overlap_paths
        self.dns_overlap_resolver = dns_overlap_resolver
        self.connection_hint_path = Path(connection_hint_path) if connection_hint_path is not None else None
        self.connection_delta_path = Path(connection_delta_path) if connection_delta_path is not None else None
        self.fqdn_runtime_path = Path(fqdn_runtime_path) if fqdn_runtime_path is not None else None
        self.confirmation_path = Path(confirmation_path) if confirmation_path is not None else None
        self.maintenance_report_path = Path(maintenance_report_path) if maintenance_report_path is not None else None
        self.managed_declaration_path = Path(managed_declaration_path) if managed_declaration_path is not None else None
        self.control_dir = Path(control_dir) if control_dir is not None else None
        self.addition_result_path = None
        self.removal_result_path = None
        self.cleanup_review = None
        self.sequence_preview = None
        self.queue_status_path = None
        self.queue_reports = False
        self.configuration_status_path = None
        self.calendar_path = None
        self.audit_session = None
        self.session_confirmations = {}
        self.decision_forms = DecisionForms()
        self.site_download_forms = DecisionForms()
        self.recovery_forms = DecisionForms()
        self.site_declarations = ()
        self.protect_file = None
        self.demo_mode = False
        self.pending_rehearsal = None
        self.pending_proposal = None
        self.required_controls = None
        self.control_stamp = None
        self.pending_pause = None
        self.pause_parent_identity = None
        self.maintenance_stop_file = Path(maintenance_stop_file) if maintenance_stop_file else None
        if self.maintenance_stop_file is not None:
            marker = self.maintenance_stop_file
            if (not marker.is_absolute() or not re.fullmatch(r'pause-[0-9a-f]{32}', marker.name)
                    or self.inventory_full_path is None or os.path.lexists(marker)):
                raise ValueError('expected a new absolute maintenance pause path and full inventory')
            fd = open_control_dir(marker.parent)
            try:
                self.pause_parent_identity = os.fstat(fd)
            finally:
                os.close(fd)
        self.pending_stop = None
        self.pending_selection = None
        self.stop_watched = None
        if self.inventory_path is not None and self.inventory_full_path is not None:
            raise ValueError('choose one inventory display mode')
        if self.inventory_before_path is not None and self.inventory_full_path is None:
            raise ValueError('before snapshot requires full after snapshot')
        if self.managed_declaration_path is not None and (self.inventory_before_path is None or self.inventory_full_path is None):
            raise ValueError('managed declaration requires two full snapshots')
        self.log_path = Path(log_path) if log_path is not None else None
        if observer_pid is not None and (not isinstance(observer_pid, int) or isinstance(observer_pid, bool) or not 1 <= observer_pid <= 4194304):
            raise ValueError("invalid observer PID")
        self.observer_pid = observer_pid
        if (not isinstance(refresh_seconds, int) or isinstance(refresh_seconds, bool)
                or (refresh_seconds != 0 and not 30 <= refresh_seconds <= 300)):
            raise ValueError("invalid refresh interval")
        self.refresh_seconds = refresh_seconds
        self.password = secrets.token_urlsafe(24)
        super().__init__(("127.0.0.1", port), Handler)


class Handler(BaseHTTPRequestHandler):
    def setup(self):
        super().setup()
        self.connection.settimeout(5)

    def log_message(self, format, *args):
        # Paths and headers can contain private data; do not log requests.
        pass

    def reply(self, status, body, referrer_policy='no-referrer', *, proposal_download=False, audit_download=False,
              decision_download=False, schedule_download=False, dns_download=False, part=None):
        data = body.encode("utf-8")
        self.send_response(status)
        if dns_download:
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Disposition", 'attachment; filename="dns-comparison.html"')
        elif schedule_download:
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Disposition", 'attachment; filename="audit-schedule.json"')
        elif decision_download:
            self.send_header("Content-Type", "application/json; charset=utf-8")
            suffix = '' if part is None else f'-{part:02}'
            self.send_header("Content-Disposition", f'attachment; filename="audit-decisions{suffix}.json"')
        elif audit_download:
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Disposition", 'attachment; filename="vpn-audit.html"')
        elif proposal_download:
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Disposition", 'attachment; filename="proposal.json"')
        else:
            self.send_header("Content-Type", "text/html; charset=utf-8")
        if status == 401:
            self.send_header("WWW-Authenticate", 'Basic realm="Scanner", charset="UTF-8"')
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", referrer_policy)
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'")
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(data)
        self.close_connection = True

    def valid_host(self):
        hosts = self.headers.get_all("Host", [])
        return hosts == ["127.0.0.1:" + str(self.server.server_port)]

    def authenticated(self):
        values = self.headers.get_all("Authorization", [])
        if len(values) != 1 or not values[0].startswith("Basic "):
            return False
        try:
            supplied = base64.b64decode(values[0][6:].encode("ascii"), validate=True)
        except (ValueError, UnicodeError, binascii.Error):
            return False
        expected = ("viewer:" + self.server.password).encode("ascii")
        return secrets.compare_digest(supplied, expected)

    def current_control_instance(self):
        path = self.server.log_path or (self.server.queue_path if self.server.queue_from_log else None)
        if self.server.control_dir is None or path is None:
            return None
        try:
            lifecycle = latest_lifecycle(read_recent_events(path, limit=2000))
            if (not eligible_instance(lifecycle) or
                    (self.server.observer_pid is not None and lifecycle['pid'] != self.server.observer_pid)):
                return None
            fd = open_control_dir(self.server.control_dir)
            os.close(fd)
            return lifecycle
        except (OSError, ValueError):
            return None

    def selection_queue(self):
        with open_regular_file(self.server.queue_path) as source:
            if self.server.queue_from_log:
                source.seek(0, 2)
                end = source.tell()
                start = max(0, end - MAX_QUEUE_BYTES)
                source.seek(start)
                raw = source.read(end - start)
                if start:
                    index = raw.find(b'\n')
                    raw = raw[index + 1:] if index >= 0 else b''
            else:
                raw = source.read(MAX_QUEUE_BYTES + 1)
                if len(raw) > MAX_QUEUE_BYTES:
                    raise ValueError('queue too large')
        text = raw.decode('utf-8-sig')
        return make_queue(summarize(text.splitlines())) if self.server.queue_from_log else json.loads(text)

    def selection_page(self):
        self.server.pending_selection = None
        try:
            queue = self.selection_queue()
            if isinstance(queue, dict) and queue.get('demo') is True:
                return self.reply(403, CONTROL_STYLE + '<h1>Демонстрационные данные</h1><p>Выбор для импорта отключён.</p><a href="/">К панели</a>')
            if not isinstance(queue, dict) or not isinstance(queue.get('candidates'), list) or len(queue['candidates']) > 5000:
                raise ValueError('invalid queue')
            names, seen, evidence = [], set(), {}
            for item in queue['candidates']:
                if not isinstance(item, dict) or item.get('decision') != 'manual_review_only':
                    continue
                try:
                    name = domain_name(item.get('domain'))
                    if name == item['domain'] and name not in seen:
                        names.append(name)
                        seen.add(name)
                        detail = []
                        count = item.get('issue_count')
                        if isinstance(count, int) and not isinstance(count, bool) and 0 <= count <= 5000:
                            detail.append('проблемных записей: ' + str(count))
                        last = item.get('last_result')
                        if isinstance(last, str) and last in SIGNAL_LABELS:
                            detail.append('последняя запись: ' + SIGNAL_LABELS[last])
                        last_status = item.get('last_attempt_http_status')
                        if type(last_status) is int and 100 <= last_status <= 599:
                            detail.append('последняя основная попытка: заголовок HTTP ' + str(last_status))
                        if item.get('log_time_order_uncertain') is not False:
                            detail.append('порядок времени не подтверждён')
                        evidence[name] = '; '.join(detail)
                        if len(names) >= 1000:
                            break
                except ValueError:
                    continue
            passive = {name: signals for name, signals in passive_choices(queue).items() if name not in seen}
        except (OSError, ValueError, UnicodeError, TypeError):
            return self.reply(503, CONTROL_STYLE + '<h1>Очередь недоступна</h1><a href="/">Назад</a>')
        nonce = secrets.token_urlsafe(32)
        self.server.pending_selection = nonce
        options = ''.join('<label><input type="checkbox" name="domain" value="' + escape(name, quote=True) +
                          '"> ' + escape(name) + (' — ' + escape(evidence[name]) if evidence[name] else '') +
                          '</label><br>' for name in names)
        passive_options = ''.join('<label><input type="checkbox" name="passive" value="' + escape(name, quote=True) +
                                  '"> ' + escape(name) + ' — ' + escape(signals) + '</label><br>'
                                  for name, signals in sorted(passive.items()))
        if passive_options:
            passive_options = ('<h2>Пассивные DNS-ошибки для ручной проверки</h2><p>Это неподтверждённые '
                               'наблюдения, а не доказательство блокировки. При выборе не запускается проверка '
                               'и не меняется маршрут.</p>' + passive_options)
        verification_input = ('<p><label>Группа для сверки снимков до и после (необязательно): '
                              '<input name="target_group" maxlength="253" autocomplete="off"></label></p>'
                              '<p><label>Результат предполагаемой операции (необязательно): '
                              '<select name="operation_result"><option value="">Не указан</option>'
                              '<option value="success">Получен ответ об успехе</option>'
                              '<option value="error">Получена ошибка</option>'
                              '<option value="unknown">Ответ неизвестен</option></select></label></p>'
                              '<p>Для разбора операции выбери один домен. Панель ничего не выполняет.</p>'
                              if self.server.inventory_before_path is not None else '')
        return self.reply(200, CONTROL_STYLE + '<h1>Предпросмотр выбранных доменов</h1>'
                          '<p>Выбери до 30 имён. Домен и его поддомены могут затронуть другие сервисы; '
                          'результат нужно проверить вручную. Настройки не изменятся.</p>'
                          '<p>Показано не более 1000 кандидатов. Данные исторические, текущее состояние не проверено. .ru исключены.</p>'
                          '<form method="post" action="/selection"><input type="hidden" name="token" value="' + nonce + '">' +
                          options + passive_options + verification_input + '<p><label>Другой домен для ручной проверки (необязательно): '
                          '<input name="manual_domain" maxlength="253" autocomplete="off"></label></p>'
                          '<p>Ручной ввод не подтверждает блокировку и не запускает проверку. .ru исключены.</p>'
                          '<p><label>Предполагаемый лимит записей в одном списке (необязательно): '
                          '<input type="number" name="limit" min="1" max="10000"></label></p>'
                          '<p><button type="submit">Показать выбранные</button></p></form><a href="/">Назад</a>',
                          referrer_policy='same-origin')

    def control_notice(self):
        if not self.server.required_controls:
            return ''
        context, first, second = map(escape, self.server.required_controls)
        return ('<aside><strong>Строгая проверка заявки включена</strong><p>Метка сети <code>' +
                context + '</code>. Порядок интерфейсов <code>' + first + '</code> → <code>' + second +
                '</code>. Для выдачи файла нужны три парных замера. Текст выбранных имён ниже '
                'не означает прохождение проверки.</p></aside>')

    def manual_page(self):
        """Offer a single manual candidate using the existing preview flow."""
        self.server.pending_selection = None
        try:
            queue = self.selection_queue()
            if not isinstance(queue, dict) or not isinstance(queue.get('candidates'), list) or len(queue['candidates']) > 5000:
                raise ValueError('invalid queue')
            if queue.get('demo') is True:
                return self.reply(403, CONTROL_STYLE + '<h1>Демонстрационные данные</h1><a href="/">К панели</a>')
        except (OSError, ValueError, UnicodeError, TypeError):
            return self.reply(503, CONTROL_STYLE + '<h1>Очередь недоступна</h1><a href="/">К панели</a>')
        nonce = secrets.token_urlsafe(32)
        self.server.pending_selection = nonce
        note = ('После предпросмотра можно отдельно подтвердить проверку по сети. '
                if self.server.audit_session and self.server.audit_session.controls
                else 'Пока доступен только предварительный просмотр. ')
        return self.reply(200, CONTROL_STYLE + '<h1>Ввести домен вручную</h1>' + self.control_notice() +
                          '<p>' + note + 'Эта форма не меняет роутер. .ru и .onion исключены.</p>'
                          '<form method="post" action="/selection"><input type="hidden" name="token" value="' + nonce + '">'
                          '<p><label>Домен: <input name="manual_domain" maxlength="253" autocomplete="off" required></label></p>'
                          '<p><label>Предполагаемый лимит списка (необязательно): '
                          '<input type="number" name="limit" min="1" max="10000"></label></p>'
                          '<p><button type="submit">Проверить формат и пересечения</button></p></form><a href="/">Назад</a>',
                          referrer_policy='same-origin')

    def stop_status_page(self):
        watched = self.server.stop_watched
        path = self.server.log_path or (self.server.queue_path if self.server.queue_from_log else None)
        if watched is None or path is None:
            return self.reply(200, CONTROL_STYLE + '<h1>Нет запроса остановки</h1><a href="/control">Назад</a>')
        try:
            event = latest_lifecycle(read_recent_events(path, limit=2000))
        except (OSError, ValueError):
            event = None
        matching_stop = bool(event and (event['pid'], event['identity'], event['control_token']) == watched
                             and event['stage'] == 'stopped')
        ended = instance_ended(event['pid'], event['identity']) if matching_stop else None
        if matching_stop and ended is True:
            reason = {'control': 'по запросу из панели', 'signal': 'по сигналу',
                      'log_limit': 'по лимиту записей', 'log_byte_limit': 'по лимиту размера журнала',
                      'log_write_error': 'из-за ошибки записи журнала', 'time_limit': 'по лимиту времени',
                      'packet_rate_limit': 'из-за высокой частоты пакетов',
                      'control_error': 'из-за ошибки канала остановки',
                      'capture_error': 'из-за ошибки наблюдения за пакетами'}.get(event['reason'], 'по неизвестной причине')
            return self.reply(200, CONTROL_STYLE + '<h1>Остановка подтверждена</h1>'
                              '<p>Наблюдатель завершился ' + reason + '. '
                              'VPN, DNS и маршруты не изменены.</p><a href="/">К панели</a>')
        detail = ('Запись об остановке найдена, но завершение процесса ещё не подтверждено.'
                  if matching_stop else 'Подходящая запись об остановке пока не найдена или журнал недоступен.')
        return self.reply(200, CONTROL_STYLE + '<meta http-equiv="refresh" content="3">'
                          '<h1>Ожидание подтверждения</h1><p>Запрос отправлен. ' + detail + ' '
                          'Если это сообщение не исчезает, проверьте журнал и состояние процесса вручную.</p>'
                          '<a href="/stop-status">Обновить</a>')
    def control_page(self):
        self.server.pending_stop = None
        instance = self.current_control_instance()
        if instance is None:
            return self.reply(200, CONTROL_STYLE + '<h1>Остановить наблюдатель</h1>'
                              '<p>Нельзя безопасно подтвердить работающий экземпляр или доступ к управлению. '
                              'Проверьте журнал, права и режим запуска.</p><a href="/">Назад</a>')
        nonce = secrets.token_urlsafe(32)
        self.server.pending_stop = (nonce, instance['pid'], instance['identity'], instance['control_token'])
        return self.reply(200, CONTROL_STYLE + '<h1>Остановить наблюдатель?</h1>'
                          '<p>Будет отправлен запрос конкретному запущенному наблюдателю. '
                          'VPN, DNS и маршруты кнопка не меняет. Запрос не гарантирует остановку: '
                          'после нажатия проверьте состояние в журнале.</p>'
                          '<form method="post" action="/stop"><input type="hidden" name="token" value="' + nonce + '">'
                          '<button type="submit">Подтвердить остановку</button></form><a href="/">Отмена</a>',
                          referrer_policy='same-origin')

    def queue_scope(self):
        session = self.server.audit_session
        return session.scope_id if session else None

    def active_pause_target(self, marker):
        if self.server.queue_status_path is None:
            return None
        try:
            raw = read_bounded_file(self.server.queue_status_path, 1024, require_stable=True)
            data = json.loads(raw.decode('ascii'), object_pairs_hook=unique_fields)
            if (not isinstance(data, dict) or type(data['version']) is not int or data['version'] != 1
                    or data['state'] != 'checking'
                    or data['pause_id'] != pause_identity(marker, self.server.pause_parent_identity)
                    or not re.fullmatch(r'audit-[a-zA-Z0-9_-]{1,64}', data['folder'])
                    or not re.fullmatch('[a-f0-9]{64}', data['digest'])
                    or data['snapshot'] != read_inventory_full(self.server.inventory_full_path)['fingerprint']):
                return False
            return data['folder'], data['digest']
        except (OSError, KeyError, TypeError, ValueError, AttributeError, RecursionError, OverflowError):
            return False

    def pause_page(self):
        marker = self.server.maintenance_stop_file
        self.server.pending_pause = None
        if marker is None:
            return self.reply(404, 'Not configured')
        if os.path.lexists(marker):
            return self.reply(409, CONTROL_STYLE + '<p>Запрос уже существует. Проверьте отчёт ревизии.</p>')
        nonce = secrets.token_urlsafe(32)
        target = self.active_pause_target(marker)
        if target is False:
            return self.reply(409, CONTROL_STYLE + '<p>Журнал не подтверждает подходящую активную проверку. Обновите страницу ревизии.</p>')
        self.server.pending_pause = (nonce, marker, time.monotonic()) + ((target,) if target else ())
        warning = ('По журналу выбрана проверка <code>' + target[0] + '</code>.' if target else
                   'Панель не проверяет, запущена ли ревизия с этим файлом остановки.')
        return self.reply(200, CONTROL_STYLE + '<h1>Приостановить ревизию списка?</h1>'
                          '<p>Текущий замер может занять до 45 секунд. Наблюдатель продолжит работу. '
                          + warning + '</p>'
                          '<form method="post" action="/pause"><input type="hidden" name="token" value="' + nonce + '">'
                          '<button type="submit">Подтвердить паузу</button></form><a href="/maintenance">Отмена</a>',
                          referrer_policy='same-origin')

    def request_pause(self, pending):
        _, marker, issued, *binding = pending
        if marker != self.server.maintenance_stop_file or not 0 <= time.monotonic() - issued <= 120:
            return self.reply(409, 'Expired confirmation')
        if self.active_pause_target(marker) != (binding[0] if binding else None):
            return self.reply(409, CONTROL_STYLE + '<p>Проверка сменилась или завершилась. Запрос паузы не отправлен.</p>')
        try:
            fd = open_control_dir(marker.parent)
            try:
                identity = self.server.pause_parent_identity
                if identity is None or not os.path.samestat(identity, os.fstat(fd)):
                    raise ValueError('pause directory changed')
                write_private_new(marker.name, 'pause\n', dir_fd=fd)
            finally:
                os.close(fd)
        except (ValueError, OSError):
            return self.reply(503, CONTROL_STYLE + '<p>Не удалось создать запрос. Проверьте отчёт.</p>')
        return self.reply(200, CONTROL_STYLE + '<p>Запрос паузы создан. Проверьте итог в журнале. Между частями ожидается stopped, внутри части — interrupted.</p>'
                          '<a href="/maintenance">К ревизии</a>')

    def batch_page(self, group_number, offset, fingerprint):
        """Only show a bounded slice of an existing local snapshot."""
        if self.server.inventory_full_path is None:
            return self.reply(503, 'Snapshot unavailable')
        try:
            source = load_snapshot(self.server.inventory_full_path)
            if snapshot_fingerprint(source) != fingerprint:
                return self.reply(409, CONTROL_STYLE + '<p>Снимок изменился. Откройте список заново.</p>'
                                  '<a href="/maintenance">К ревизии</a>')
            groups = normalize(source)
            name = sorted(groups)[group_number]
            plan = prepare_batch(source, name, offset=offset)
            if not plan['selected'] or offset % MAX_DOMAINS:
                raise ValueError('invalid batch')
        except (ValueError, IndexError, TypeError, OSError, OverflowError, RecursionError):
            return self.reply(400, 'Invalid batch')
        links = ['<a href="/maintenance#group-' + str(group_number) + '">К группе</a>']
        for label, start in [('Назад', offset - MAX_DOMAINS), ('Далее', plan['next_offset'])]:
            if start is not None and start >= 0:
                links.append('<a href="/batch/' + str(group_number) + '/' + str(start) + '/' +
                             fingerprint + '">' + label + '</a>')
        items = []
        for entry in plan['selected']:
            notes = []
            if shared_platform_scope(entry):
                notes.append('общая платформа')
            if gaming_platform_scope(entry):
                notes.append('игровой сервис')
            if service_check(entry) and not gaming_platform_scope(entry) and not shared_platform_scope(entry):
                notes.append(service_check(entry))
            if any(entry in other['entries'] for key, other in groups.items() if key != name):
                notes.append('повтор в другой группе')
            items.append('<li><code>' + escape(entry) + '</code> ' + ' · '.join(notes) + '</li>')
        navigation = '<nav class="review">' + ''.join(links) + '</nav>'
        badge = '<strong>Демонстрация · вымышленные данные</strong>' if self.server.demo_mode else ''
        body = (REVIEW_STYLE + navigation + badge + '<h1>План проверки · ' + escape(name) + '</h1>'
                '<p>Строки ' + str(offset + 1) + '–' + str(offset + len(items)) + ' из ' +
                str(plan['eligible_total']) + ' подходящих. Пропущено в группе по правилам отбора — ' +
                str(plan['skipped_special_or_invalid']) + '.</p><p>До ' + str(len(items) * 3) +
                ' последовательных сравнений. Для трёх раундов потребуется минимум 10 минут. '
                'Это предварительный просмотр. Запросы к доменам не отправлялись.</p>'
                '<section><ol start="' + str(offset + 1) + '">' + ''.join(items) + '</ol></section>' +
                navigation + '<details><summary>Параметры для сверки</summary><p>Смещение ' + str(offset) +
                '</p><p>SHA-256 порции для параметра <code>--expect-batch</code></p><code>' +
                batch_digest(plan) + '</code><p>Отпечаток снимка</p><code>' + fingerprint + '</code></details>')
        return self.reply(200, CONTROL_STYLE + body)

    def maintenance_page(self):
        """List saved entries for later review; never probe or change routes."""
        if self.server.inventory_full_path is None:
            return self.reply(503, CONTROL_STYLE + '<h1>Снимок списков не подключён</h1><a href="/">К панели</a>')
        try:
            snapshot = read_inventory_full(self.server.inventory_full_path)
            sequence_html = ''
            try:
                protected = read_protected(self.server.protect_file)
            except (OSError, ValueError):
                protected = None
            if snapshot['groups']:
                overview = sequence_summary(snapshot['groups'], sorted(snapshot['groups']))
                metrics = [('Уникальные имена', overview['unique_domains']),
                           ('Повторные строки', overview['duplicate_rows']),
                           ('Порции до 30 имён', len(overview['batches'])),
                           ('Макс. сравнений', overview['maximum_comparisons'])]
                sequence_html = ('<dl class="metrics">' +
                                 ''.join('<div><dt>' + label + '</dt><dd>' + str(value) + '</dd></div>'
                                         for label, value in metrics) + '</dl>')
                if overview['batches']:
                    hours, minutes = divmod((overview['ideal_full_pass_seconds'] + 59) // 60, 60)
                    duration = (f'{hours} ч ' if hours else '') + f'{minutes} мин'
                    sequence_html += (f'<p>Все списки снимка за три раунда · примерно {duration} '
                                      'при мгновенных ответах. Ожидание сети увеличит время. '
                                      'Это оценка, проверка со страницы не запускается.</p>')
                    if len(overview['batches']) > 32 or len(snapshot['groups']) > 32:
                        sequence_html += '<p>Разделите списки на несколько запусков. В одной очереди до 32 списков и до 32 частей.</p>'
            if self.server.sequence_preview is not None:
                fingerprint, preview_html = self.server.sequence_preview
                sequence_html += (preview_html if fingerprint == snapshot['fingerprint'] else
                                  '<p>Снимок изменён. Очередь при запуске панели устарела.</p>')
            recovery, recovery_message = None, ''
            if self.server.audit_session is not None and not self.server.demo_mode:
                from audit_session import panel
                sequence_html = panel(self.server.audit_session, snapshot['fingerprint']) + sequence_html
                session = self.server.audit_session
                with session.lock:
                    result = session.site_result
                if (self.server.site_declarations and result and result['reason'] == 'review'
                        and result['finished'] <= session.clock() <= datetime.fromisoformat(result['expiry'])
                        and snapshot['fingerprint'] == session.manual['job']['snapshot']):
                    sequence_html += ('<p><a href="/site-lists/' + result['evidence_sha256'] +
                                      '">Выбрать VPN-список для ' + escape(result['name']) + '</a></p>')
            if self.server.configuration_status_path is not None:
                sequence_html += configuration_status(self.server.configuration_status_path, datetime.now(timezone.utc))
            if self.server.queue_status_path is not None:
                sequence_html += queue_status(self.server.queue_status_path, snapshot['fingerprint'],
                                              datetime.now(timezone.utc), allow_summary=self.server.queue_reports
                                              and protected is not None and not self.server.demo_mode,
                                              expected_scope=self.queue_scope())
            batch, batch_message = None, ''
            removal_message = ''
            if self.server.removal_result_path:
                removal_message = restore_preview(self.server.inventory_before_path, self.server.inventory_full_path,
                                                  self.server.removal_result_path, snapshot['fingerprint'])
            elif self.server.cleanup_review:
                from cleanup_review import render as render_cleanup
                removal_message = render_cleanup(self.server, snapshot['fingerprint'], datetime.now(timezone.utc))
            elif self.server.addition_result_path is not None:
                removal_message = undo_preview(self.server.inventory_before_path, self.server.inventory_full_path,
                                               self.server.addition_result_path, snapshot['fingerprint'])
            elif self.server.inventory_before_path is not None:
                try:
                    before = load_snapshot(self.server.inventory_before_path)
                    after = load_snapshot(self.server.inventory_full_path)
                    removal = detect_saved_removal(before, after)
                    if removal['state'] == 'single_removal_in_saved_text':
                        is_comparable = removal['verification']['historical_match_for_manual_review']
                        removal_message = ('<p>В двух сохранённых снимках обнаружено единственное удаление: ' +
                                           escape(removal['domain']) + ' из группы ' + escape(removal['group']) +
                                           ('. Источники и порядок времени указаны одинаково и последовательно.' if is_comparable else
                                            '. Источник или порядок времени не подтверждён.') +
                                           ' Это не проверка роутера и не выполнение удаления.</p>')
                    else:
                        removal_message = '<p>По сохранённым снимкам нельзя однозначно выделить одно удаление.</p>'
                except (OSError, ValueError, UnicodeError, TypeError, OverflowError):
                    removal_message = '<p>Не удалось сопоставить снимки удаления.</p>'
            if self.server.confirmation_path is not None and not self.server.cleanup_review:
                try:
                    raw = read_bounded_file(self.server.confirmation_path, 65536, require_stable=True)
                    series = json.loads(raw.decode('utf-8-sig'), object_pairs_hook=unique_fields)
                    if isinstance(series, dict) and series.get('purpose') == 'recovery':
                        from control_review import recovery_context
                        stamp = datetime.now(timezone.utc).isoformat()
                        check = recovery_context(series, stamp)
                        name = check['domain']
                        if self.server.required_controls:
                            context, first, second = self.server.required_controls
                            interfaces = [item['interface'] for item in series['comparisons'][0]['observations']]
                            if context != series['context_label'] or interfaces != [first, second]:
                                raise ValueError('different recovery context')
                        if not any(name in group['entries'] for group in snapshot['groups'].values()):
                            raise ValueError('domain not present in inventory')
                        message = persistence_message({'control_state': check['state']})
                        recovery_message = ('<h2>Проверка перед очисткой</h2><p><code>' + escape(name) +
                                            '</code> · ' + escape(message) + '</p>')
                        recovery = dict(domain=name, state='repeated_root_responses_review_manually'
                                        if check['state'] == 'recovery_manual_review' else 'unclear')
                    elif isinstance(series, dict) and 'control_series' in series:
                        recovery_message = '<p>Парную проверку смотрите на главной странице. Для удаления правил она не используется.</p>'
                    else:
                        recovery = assess_recovery(series, datetime.now(timezone.utc).isoformat())
                except (OSError, ValueError, UnicodeError, TypeError, OverflowError, RecursionError, IndexError, KeyError):
                    recovery_message = '<p>Сохранённую серию для ревизии прочитать или проверить не удалось.</p>'
            if self.server.maintenance_report_path is not None:
                try:
                    raw = read_bounded_file(self.server.maintenance_report_path, 2 * 1024 * 1024, require_stable=True)
                    report_data = json.loads(raw.decode('utf-8-sig'), object_pairs_hook=unique_fields)
                    now = datetime.now(timezone.utc)
                    batch = read_maintenance_report(self.server.maintenance_report_path, now.isoformat(), report_data)
                    same_snapshot = batch['snapshot_fingerprint'] is not None and batch['snapshot_fingerprint'] == snapshot['fingerprint']
                    if same_snapshot:
                        saved_snapshot = load_snapshot(self.server.inventory_full_path)
                        offset = report_data.get('window_offset')
                        expected = prepare_batch(saved_snapshot, batch['source_group'],
                                                 list(batch['states']) if offset is None else None,
                                                 0 if offset is None else offset)
                        if (expected['selected'] != list(batch['states']) or
                                any(expected[key] != report_data.get(key) for key in
                                    ('snapshot_fingerprint', 'eligible_total', 'not_selected',
                                     'skipped_special_or_invalid', 'window_offset', 'next_offset'))):
                            raise ValueError('maintenance batch does not match snapshot')
                    batch_message = ('<p>В сохранённом отчёте: выбранных имён ' + str(len(batch['states'])) +
                                     ', остальных подходящих в том снимке ' + str(batch['not_selected']) +
                                     ', особых или неподходящих ' + str(batch['skipped_special_or_invalid']) +
                                     '. Числа могут не совпадать с текущим состоянием роутера.</p>')
                    if not same_snapshot:
                        batch_message += '<p>Снимок в отчёте не совпал или не указан; результаты к списку не привязаны.</p>'
                    else:
                        reason = {'completed': 'цикл завершён', 'time_limit': 'истекло время',
                                  'paths_unverified': 'не удалось подтвердить два разных стабильных выхода. Проверьте подключения и запустите порцию заново',
                                  'probe_failures': 'три проверки подряд не дали результата. Проверьте DNS и доступность сети перед повторным запуском порции',
                                  'interrupted': 'прервано', 'clock_changed': 'изменились часы'}[batch['reason']]
                        if batch.get('checkpoint_round'):
                            reason = ('сохранена промежуточная копия после раунда ' + str(batch['checkpoint_round']) +
                                      ' из 3. Сначала убедитесь, что исходная проверка уже завершилась')
                        counts = list(batch['states'].values())
                        if protected is not None:
                            batch_message = maintenance_summary(batch, CoverageIndex(snapshot['groups']), protected) + batch_message
                            batch_message += ('<p><a href="/audit-report/' + hashlib.sha256(raw).hexdigest() +
                                              '">Скачать отчёт HTML</a> · файл содержит домены из этой порции.</p>')
                        if protected is not None and not self.server.demo_mode:
                            batch_message += ('<p><a href="/decisions/' + hashlib.sha256(raw).hexdigest() +
                                              '">Отметить решения по доменам</a></p>')
                        batch_message += (
                            '<h2>Последняя сохранённая порция · ' + escape(batch['source_group']) +
                            '</h2><p>Состояние по отчёту — ' + reason + '. Записано сравнений ' +
                            str(batch['recorded_count']) + ' из ' + str(3 * len(counts)) +
                            '. Количество записей не гарантирует качество проверки.</p>' +
                            progress_bar('Сохранённые сравнения', batch['recorded_count'], 3 * len(counts)) +
                            '<small>Без записи — ' + str(3 * len(counts) - batch['recorded_count']) +
                            '. Сюда входят пропуски из-за ошибок и ограничений сайта.</small>' +
                            '<details><summary>Технические подробности</summary><ul><li>Повторные ответы 2xx по обоим путям — ' +
                            str(counts.count('repeated_root_responses_review_manually')) +
                            '</li><li>Повторные различия — ' +
                            str(counts.count('repeated_difference_review_manually')) +
                            '</li><li>Ограничение частоты запросов (429) — ' +
                            str(counts.count('rate_limited')) + '</li></ul></details>')
                    if same_snapshot and batch['reason'] in ('interrupted', 'time_limit'):
                        try:
                            _, resume = resume_plan(saved_snapshot, batch['source_group'], report_data, now)
                            remaining = sum(3 - len(items) for name, items in resume['histories'].items()
                                            if name not in resume['errors'])
                            batch_message += ('<p>Для продолжения этой порции осталось сравнений: ' + str(remaining) +
                                              '. Пропущено имён с ошибками: ' + str(len(resume['errors'])) +
                                              '. Проверка возможности продолжения выполнена по сохранённым данным; '
                                              'запуск и текущие маршруты здесь не проверяются.</p>')
                        except (OSError, ValueError, UnicodeError, TypeError, OverflowError, KeyError):
                            batch_message += '<p>Продолжение по этому отчёту не прошло проверку сохранённых данных.</p>'
                    if batch['needs_repeat']:
                        batch_message += ('<p>Для ' + str(batch['needs_repeat']) +
                                          ' имён серия неполная или неоднозначная; перед следующей порцией нужна проверка этих результатов.</p>')
                    if same_snapshot and batch['next_offset'] is not None and batch['reason'] == 'completed':
                        batch_message += ('<p>Следующая порция того же неизменённого снимка начинается с позиции ' +
                                          str(batch['next_offset']) + '. Это не подтверждает, что другие записи проверены.</p>')
                    if batch['source_group'] not in snapshot['groups']:
                        batch_message += '<p>Группа из отчёта отсутствует в сохранённом снимке; результаты не сопоставлены.</p>'
                except (OSError, ValueError, UnicodeError, TypeError, OverflowError):
                    batch = None
                    batch_message = '<p>Сохранённый отчёт ревизии недоступен или недействителен.</p>'
            groups = []
            links = []
            guarded = set()
            if protected is None:
                sequence_html += '<p role="alert">Файл личной защиты недоступен или повреждён. Решения и скачивание отчёта приостановлены. Проверьте файл и обновите страницу.</p>'
            elif protected:
                guarded = {entry for group in snapshot['groups'].values() for entry in group['entries']
                           if protected_scope(entry, protected)}
                sequence_html += f'<p>Под личной защитой в снимке — {len(guarded)} уникальных доменов. Учитываются также родительские записи и поддомены.</p>'
            for name, group in sorted(snapshot['groups'].items()):
                buckets = {}
                anchor = 'group-' + str(len(groups))
                links.append('<a href="#' + anchor + '">' + escape(name) + '</a>')
                for entry in sorted(group['entries']):
                    notes = []
                    category = 'special'
                    if excluded_from_vpn(entry):
                        notes.append('.ru — проверить как исключение для VPN')
                    elif onion_name(entry):
                        notes.append('.onion — не проверять обычным DNS')
                    else:
                        try:
                            if domain_name(entry) != entry:
                                notes.append('нестандартная запись — ручная проверка')
                            else:
                                category = 'other'
                                if shared_platform_scope(entry):
                                    category = 'scope'
                                    notes.append('общая платформа — возможны другие сервисы')
                                if gaming_platform_scope(entry):
                                    category = 'scope'
                                    notes.append('игровой сервис — функции могут различаться')
                        except ValueError:
                            notes.append('необычная запись — ручная проверка')
                    if entry in guarded:
                        notes.append('личная защита — оставить в VPN')
                    if recovery and recovery['domain'] == entry:
                        if recovery['state'] == 'repeated_root_responses_review_manually':
                            category = 'recovery'
                            notes.append('в истории есть разнесённые ответы 2xx — ручная проверка; удаление не подтверждено')
                        elif recovery['state'] == 'repeated_difference_review_manually':
                            category = 'difference'
                            notes.append('повторяющийся сбой на первом пути — ручная проверка; причина не установлена')
                        else:
                            category = 'unclear'
                            notes.append('сохранённой серии недостаточно для вывода о восстановлении')
                    if batch and same_snapshot and batch['source_group'] == name and entry in batch['states']:
                        if batch['states'][entry] == 'repeated_root_responses_review_manually':
                            category = 'recovery'
                            info = batch['details'][entry]
                            notes.append('в отчёте ревизии разнесённые ответы 2xx — ручная проверка; '
                                         'удаление не подтверждено; проверок: ' + str(info['sample_count']) +
                                         ', от ' + info['first_started_at'] + ' до ' + info['last_started_at'])
                        elif batch['states'][entry] == 'repeated_difference_review_manually':
                            category = 'difference'
                            notes.append('повторяющийся сбой на первом пути — ручная проверка; причина не установлена')
                        elif batch['states'][entry] == 'rate_limited':
                            category = 'limited'
                            notes.append('сервер ответил 429: дальнейшие пробы этого домена прекращены; нужна ручная проверка')
                        elif batch['states'][entry] == 'incomplete' and 'partial_note' in batch['details'].get(entry, {}):
                            category = 'unclear'
                            info = batch['details'][entry]
                            notes.append(info['partial_note'] + '. Сохранено сравнений ' + str(info['sample_count']) + ' из 3')
                        else:
                            category = 'unclear'
                            notes.append('отчёт ревизии не подтверждает восстановление')
                        if (recovery and recovery['domain'] == entry and
                                {recovery['state'], batch['states'][entry]} ==
                                {'repeated_root_responses_review_manually', 'repeated_difference_review_manually'}):
                            category = 'conflict'
                            notes.append('результаты расходятся — повторить проверку в одинаковых условиях')
                    if service_check(entry):
                        notes.append(service_check(entry))
                    description = '<small>' + escape('; '.join(notes)) + '</small>' if notes else ''
                    buckets.setdefault(category, []).append('<li><code>' + escape(entry) + '</code>' +
                                                            description + '</li>')
                excluded = len(group['excluded_entries'])
                count = len(group['entries'])
                free = max(0, 300 - count - excluded)
                plan_link = ''
                if overview['groups'][len(groups)]['eligible']:
                    plan_link = ('<nav class="review"><a href="/batch/' + str(len(groups)) + '/0/' +
                                 snapshot['fingerprint'] + '">Посмотреть план проверки</a></nav>')
                groups.append('<section class="review-group" id="' + anchor + '"><h2>' + escape(name) +
                              '</h2><p>Записей: ' + str(count) + '; исключений: ' + str(excluded) +
                              '; свободных строк по оценке сканера: ' + str(free) +
                              '; привязок к маршрутам в снимке: ' + str(len(group['routes'])) +
                              '</p>' + plan_link + review_sections(buckets) + '</section>')
            navigation = '<nav class="review" aria-label="Группы">' + ''.join(links) + '</nav>'
            action = ('<strong>Демонстрация · вымышленные данные</strong><a href="/examples/recovery">Примеры проверки</a>'
                      '<a href="/demo-dns">Ошибка DNS</a><a href="/demo-cycle">Как вернуть домен</a>'
                      '<a href="/demo-queue-review">Сводка двух списков</a>' if self.server.demo_mode
                      else '<a href="/manual">Ввести домен</a>')
            body = (REVIEW_STYLE + '<nav class="review"><a href="/">К панели</a>' + action +
                    '<a href="/find-in-lists">Поиск в списках</a><a href="/schedule">Расписание</a></nav>'
                    '<h1>Ревизия списков</h1><p class="stamp">Снимок от ' + snapshot_time(snapshot['created_at']) +
                    '</p><details class="info"><summary>Как читать отчёт</summary>'
                    '<p>Здесь показаны все группы снимка, включая группы без VPN. Это не текущее состояние роутера. '
                    'При открытии страницы сетевые проверки доменов не выполнялись, списки и маршруты не менялись. '
                    'Исключения учтены в оценке вместимости, их имена скрыты. Повторные строки считаются отдельно. '
                    'План учитывает до трёх сравнений для каждой подходящей строки.</p>'
                    '<p>Ответ главной страницы не подтверждает работу всего сервиса. Время замеров, '
                    'маршруты пакетов и полнота истории независимо не проверялись.</p></details>' +
                    ('<p><a href="/pause">Приостановить ревизию</a></p>' if self.server.maintenance_stop_file else '') +
                    sequence_html + removal_message + recovery_message + batch_message + navigation + ''.join(groups) +
                    ('<p><a href="/dns-overlap">Пересечение сохранённых DNS-ответов</a></p>'
                     if self.server.dns_overlap_paths else '') + '<p><a href="/">К панели</a></p>')
            return self.reply(200, CONTROL_STYLE + body)
        except (OSError, ValueError, UnicodeError, TypeError, RecursionError, OverflowError):
            stop = ('<p><a href="/session-stop">Остановить сеанс</a></p>'
                    if self.server.audit_session and not self.server.demo_mode else '')
            return self.reply(503, CONTROL_STYLE + '<h1>Снимок списков недоступен</h1>' + stop + '<a href="/">К панели</a>')

    def dns_overlap_page(self):
        if not self.server.dns_overlap_paths or not self.server.dns_overlap_resolver:
            return self.reply(503, CONTROL_STYLE + '<h1>DNS-ответы не подключены</h1><a href="/">К панели</a>')
        try:
            result = read_dns_overlap(self.server.dns_overlap_paths, self.server.dns_overlap_resolver)
            addresses = ''.join('<li>' + escape(address) + '</li>' for address in result['shared_addresses'])
            body = ('<h1>Пересечение DNS-ответов</h1><p>' + escape(' и '.join(result['domains'])) +
                    ', тип ' + escape(result['question_type']) + ', резолвер ' + escape(result['resolver']) +
                    '.</p><p>Время сохранённых проб: ' +
                    escape(' и '.join(result['sample_times'])) + '. Интервал между пробами: ' +
                    str(round(result['seconds_between_samples'], 1)) + ' с.</p>' +
                    ('<ul>' + addresses + '</ul>' if addresses else '<p>Общих адресов в этих ответах нет.</p>') +
                    '<p>Это исторические ответы одного резолвера. Совпадение может измениться, '
                    'а его отсутствие не исключает пересечения. Маршрут не проверен.</p>'
                    '<p><a href="/maintenance">К спискам</a></p>')
            return self.reply(200, CONTROL_STYLE + body)
        except (OSError, UnicodeError, ValueError, TypeError, OverflowError):
            return self.reply(503, CONTROL_STYLE + '<h1>DNS-ответы недоступны или несопоставимы</h1><a href="/">К панели</a>')

    def site_offer(self, name):
        session = self.server.audit_session
        if not session or not session.controls or self.server.demo_mode:
            return ''
        from audit_session import IDLE
        from domain_session import archive_full, site_name
        reference = session.controls[0]
        try:
            name = site_name(name, reference)
        except ValueError:
            return '<p>Для сравнения нужен другой контрольный домен.</p>'
        state, revision, _ = session.view()
        if state not in IDLE:
            return '<a href="/maintenance">Проверить состояние сеанса</a>'
        if archive_full(session.root):
            return '<p>Архив проверок доменов заполнен. <a href="/maintenance">Как освободить место</a></p>'
        with session.lock:
            if session.reference_limited:
                return '<p>Контрольный сайт попросил сократить частоту запросов. Новая проверка недоступна.</p>'
            if name in session.site_limits:
                until = session.site_limits[name]
                if until is None:
                    return '<p>Сайт ограничил запросы. Повторная проверка в этом сеансе недоступна.</p>'
                if session.clock() < until:
                    return '<p>Повторная проверка доступна с ' + escape(until.isoformat(timespec='seconds')) + '.</p>'
        token = secrets.token_urlsafe(32)
        self.server.session_confirmations['site'] = (token, time.monotonic(), session, revision, name)
        return ('<section><h2>Проверить один домен</h2><p><code>' + escape(name) +
                '</code> · контрольный сайт <code>' + escape(reference) + '</code>.</p>'
                '<p>После подтверждения сканер отправит HTTPS-запросы через ' +
                escape(session.first) + ' и ' + escape(session.second) +
                '. Для сверки выходов используется api.ipify.org. До трёх раундов с интервалами от пяти минут. '
                'Отчёт с сетевыми адресами сохранится в папке сеанса. Список VPN не изменится.</p>'
                '<form method="post" action="/session-site"><input type="hidden" name="token" value="' +
                token + '"><button>Подтвердить проверку домена</button></form></section>')

    def session_action(self, action, form=None):
        session = self.server.audit_session
        if session is None or self.server.demo_mode:
            return self.reply(404, 'Unavailable')
        state, revision, _ = session.view()
        back = '<p><a href="/maintenance">Вернуться к ревизии</a></p>'
        if form is not None:
            pending = self.server.session_confirmations.get(action)
            if (not pending or len(form) != 1 or form[0][0] != 'token'
                    or not form[0][1].isascii() or not secrets.compare_digest(pending[0], form[0][1])):
                return self.reply(403, CONTROL_STYLE + '<p>Откройте подтверждение заново.</p>' + back)
            del self.server.session_confirmations[action]
            if (not 0 <= time.monotonic() - pending[1] <= 120 or pending[2] is not session
                    or not session.request(action, pending[3], *pending[4:])):
                return self.reply(409, CONTROL_STYLE + '<p>Состояние изменилось, подтверждение устарело или действует пауза после проверки.</p>' + back)
            return self.reply(202, CONTROL_STYLE + '<p>Запрос принят. Проверьте состояние в ревизии.</p>' + back)
        if not session.available(action):
            return self.reply(409, CONTROL_STYLE + '<p>Действие сейчас недоступно.</p>' + back)
        token = secrets.token_urlsafe(32)
        self.server.session_confirmations[action] = (token, time.monotonic(), session, revision)
        if action == 'run':
            title = 'Проверить сейчас'
            note = ('Списки · ' + escape(', '.join(session.groups)) + '. Интерфейсы · ' +
                    escape(session.first) + ' и ' + escape(session.second) +
                    f". До {session.manual['maximum_comparisons']} сравнений. Будут отправлены сетевые запросы "
                    'к сайтам из снимка. Задание выполняется по одному домену за раз. Маршруты не изменятся.')
        elif action == 'pause':
            title = 'Поставить на паузу'
            note = ('После текущего запроса сканер сохранит замеры. Запуски по расписанию будут пропущены '
                    'до продолжения. Оставьте терминал открытым.')
        elif action == 'resume':
            title = 'Продолжить проверку'
            note = ('Сканер сверит сохранённые замеры и повторно начнёт сетевые запросы к оставшимся доменам. '
                    'Если данные изменены или устарели, продолжение отменится. Расписание возобновится после успешного прохода.')
        else:
            title = 'Остановить сеанс'
            note = ('Текущий запрос может занять до 45 секунд. Новые проверки по расписанию прекратятся. '
                    'Чтобы снова разрешить запуски, потребуется перезапустить панель из терминала. '
                    'Наблюдатель, VPN и DNS продолжат работать независимо.')
        return self.reply(200, CONTROL_STYLE + '<h1>' + title + '?</h1><p>' + note +
                          '</p><form method="post" action="/session-' + action +
                          '"><input type="hidden" name="token" value="' + token + '"><button>' +
                          title + '</button></form>' + back, referrer_policy='same-origin')

    def do_GET(self):
        if not self.valid_host():
            return self.reply(400, "Invalid host")
        if not self.authenticated():
            return self.reply(401, "Authentication required")
        if len(self.path) > 2048:
            return self.reply(400, "Invalid query")
        try:
            parsed = urlsplit(self.path)
        except ValueError:
            return self.reply(400, "Invalid query")
        if parsed.path == '/find-in-lists' and not (parsed.scheme or parsed.netloc or parsed.fragment):
            return self.find_in_lists(parsed.query)
        if self.path == '/pause':
            return self.pause_page()
        lists = re.fullmatch(r'/site-lists/([0-9a-f]{64})', self.path)
        if lists and not self.server.demo_mode:
            return self.site_lists(lists[1])
        if self.path in ('/session-run', '/session-stop', '/session-pause', '/session-resume'):
            return self.session_action(self.path[9:])
        decision = re.fullmatch(r'/decisions/([a-f0-9]{64})', self.path)
        if decision and not self.server.demo_mode:
            return self.decisions(decision[1])
        part = re.fullmatch(r'/queue-decisions/([a-f0-9]{64})/([1-9]|[12][0-9]|3[012])', self.path)
        if part and not self.server.demo_mode:
            return self.decisions(part[1], part=int(part[2]))
        recovery = re.fullmatch(r'/queue-recovery/([a-f0-9]{64})/([1-9]|[12][0-9]|3[012])/([0-9]|[12][0-9])', self.path)
        if recovery and not self.server.demo_mode:
            return self.queue_recovery(recovery[1], int(recovery[2]), int(recovery[3]))
        dns_download = re.fullmatch(r'/dns-report/([a-f0-9]{64})', self.path)
        if dns_download and self.server.dns_result_path:
            from dns_report import document
            try:
                html = document(self.server.dns_result_path, expected=dns_download[1])
            except (OSError, ValueError, TypeError, RecursionError, OverflowError):
                return self.reply(409, CONTROL_STYLE + '<p>Отчёт DNS изменился или недоступен. Обновите страницу.</p>')
            return self.reply(200, html, dns_download=True)
        whole = re.fullmatch(r'/queue-report/([a-f0-9]{64})', self.path)
        if (whole and self.server.queue_reports and not self.server.demo_mode
                and self.server.inventory_full_path and self.server.queue_status_path):
            from audit_queue import published_summary
            try:
                page = published_summary(self.server.inventory_full_path, self.server.queue_status_path,
                                         datetime.now(timezone.utc), expected=whole[1],
                                         protect_file=self.server.protect_file, expected_scope=self.queue_scope())
            except (OSError, ValueError, TypeError, RecursionError, KeyError, OverflowError):
                return self.reply(409, CONTROL_STYLE + '<p>Проверьте свежесть очереди, снимок, сохранённые части '
                                  'и файл личной защиты. <a href="/maintenance">К ревизии</a></p>')
            return self.reply(200, page, audit_download=True)
        download = re.fullmatch(r'/audit-report/([a-f0-9]{64})', self.path)
        if download and self.server.inventory_full_path and self.server.maintenance_report_path:
            from audit_report import render_report
            try:
                page = render_report(self.server.inventory_full_path, self.server.maintenance_report_path,
                                     datetime.now(timezone.utc), expected_hash=download[1], demo=self.server.demo_mode,
                                     protected=read_protected(self.server.protect_file))
            except (OSError, ValueError, TypeError, RecursionError, KeyError, OverflowError):
                return self.reply(409, CONTROL_STYLE + '<p>Отчёт изменился, устарел или не соответствует снимку. '
                                  '<a href="/maintenance">Вернуться к ревизии</a></p>')
            return self.reply(200, page, audit_download=True)
        if parsed.path in ('/schedule', '/schedule.json') and not parsed.scheme and not parsed.netloc and not parsed.fragment:
            try:
                download = parsed.path == '/schedule.json'
                body = calendar_page(self.server.calendar_path, parsed.query, datetime.now(timezone.utc), download)
                if download:
                    return self.reply(200, body, schedule_download=True)
            except (ValueError, OverflowError, ImportError, OSError, TypeError, RecursionError):
                return self.reply(400, CONTROL_STYLE + '<p>Проверьте время, день и часовой пояс. '
                                  'Если указан файл расписания, проверьте его или '
                                  '<a href="/schedule?frequency=off">откройте пустую форму</a>. '
                                  'Если база часовых поясов недоступна, укажите UTC.</p>'
                                  '<a href="/schedule">Вернуться к расписанию</a>')
            return self.reply(200, CONTROL_STYLE + REVIEW_STYLE + body)
        if parsed.path == '/control' and not parsed.scheme and not parsed.netloc and not parsed.fragment and not parsed.query:
            return self.control_page()
        if parsed.path == '/stop-status' and not parsed.scheme and not parsed.netloc and not parsed.fragment and not parsed.query:
            return self.stop_status_page()
        if parsed.path == '/selection' and not parsed.scheme and not parsed.netloc and not parsed.fragment and not parsed.query:
            return self.selection_page()
        if parsed.path == '/manual' and not parsed.scheme and not parsed.netloc and not parsed.fragment and not parsed.query:
            return self.manual_page()
        if parsed.path == '/maintenance' and not parsed.scheme and not parsed.netloc and not parsed.fragment and not parsed.query:
            return self.maintenance_page()
        if self.server.demo_mode and self.path == '/demo-queue-review':
            from demo_cases import queue_example
            try:
                page = queue_example()
            except (OSError, ValueError, TypeError, RecursionError, OverflowError):
                return self.reply(503, CONTROL_STYLE + '<p>Не удалось подготовить пример сводки.</p>')
            return self.reply(200, page)
        if self.server.demo_mode and self.path == '/demo-dns':
            from demo_cases import dns_example
            return self.reply(200, CONTROL_STYLE + REVIEW_STYLE +
                              '<nav class="review"><a href="/maintenance">К ревизии</a></nav>'
                              '<h1>Пример проверки DNS</h1><p>Все данные вымышлены.</p>' + dns_example())
        if self.server.demo_mode and self.path == '/demo-cycle':
            from demo_cases import render_cycle
            try:
                page = render_cycle()
            except (OSError, ValueError, TypeError, RecursionError, OverflowError):
                return self.reply(503, CONTROL_STYLE + '<p>Не удалось проверить временную копию.</p>')
            return self.reply(200, CONTROL_STYLE + REVIEW_STYLE + page)
        if self.server.demo_mode and self.path.startswith('/examples/'):
            from demo_cases import CASES, render_case
            key = self.path[len('/examples/'):]
            if key not in CASES:
                return self.reply(404, 'Not found')
            return self.reply(200, CONTROL_STYLE + REVIEW_STYLE + render_case(key))
        batch = re.fullmatch(r'/batch/([0-9]{1,5})/([0-9]{1,5})/([0-9a-f]{64})', self.path)
        if batch:
            return self.batch_page(int(batch[1]), int(batch[2]), batch[3])
        if parsed.path == '/dns-overlap' and not parsed.scheme and not parsed.netloc and not parsed.fragment and not parsed.query:
            return self.dns_overlap_page()
        if parsed.path != "/" or parsed.scheme or parsed.netloc or parsed.fragment:
            return self.reply(404, "Not found")
        try:
            params = (parse_qsl(parsed.query, keep_blank_values=True, strict_parsing=True, max_num_fields=1)
                      if parsed.query else [])
            if params and params[0][0] != "q":
                raise ValueError("invalid parameter")
            search = params[0][1] if params else ""
            if len(search) > 100 or any(ord(ch) < 32 or ord(ch) == 127 for ch in search):
                raise ValueError("invalid search")
        except ValueError:
            return self.reply(400, "Invalid query")
        try:
            with open_regular_file(self.server.queue_path) as source:
                if self.server.queue_from_log:
                    source.seek(0, 2)
                    end = source.tell()
                    start = max(0, end - MAX_QUEUE_BYTES)
                    source.seek(start)
                    data = source.read(end - start)
                    if start:
                        newline = data.find(b"\n")
                        data = data[newline + 1:] if newline >= 0 else b""
                else:
                    data = source.read(MAX_QUEUE_BYTES + 1)
                    if len(data) > MAX_QUEUE_BYTES:
                        raise ValueError("queue too large")
            decoded = data.decode("utf-8-sig")
            queue = make_queue(summarize(decoded.splitlines())) if self.server.queue_from_log else json.loads(decoded)
            if self.server.queue_from_log:
                queue["partial_history"] = start > 0
            if self.server.comparison_dir is not None:
                try:
                    queue = attach_available(queue, load_directory(self.server.comparison_dir))
                except (OSError, ValueError, TypeError, UnicodeError):
                    queue["comparison_error"] = True
            lifecycle_path = self.server.log_path or (self.server.queue_path if self.server.queue_from_log else None)
            lifecycle = None
            events = None
            if lifecycle_path is not None:
                try:
                    recent = read_recent_events(lifecycle_path, limit=2000)
                    lifecycle = latest_lifecycle(recent)
                    if self.server.log_path is not None:
                        events = recent[-MAX_LOG_LINES:]
                except (OSError, ValueError):
                    if self.server.log_path is not None:
                        events = ["Журнал недоступен"]
            state = None
            if lifecycle is not None and self.server.observer_pid is None:
                if lifecycle["stage"] == "stopped":
                    state = "В журнале отмечена остановка; текущее состояние не подтверждено."
                elif lifecycle["identity"] is None:
                    state = "У записи нет идентификатора запуска; состояние не подтверждено."
                else:
                    state = inspect_observer(lifecycle["pid"], expected_identity=lifecycle["identity"])
            elif self.server.observer_pid is not None:
                identity = lifecycle["identity"] if lifecycle and lifecycle["pid"] == self.server.observer_pid else None
                state = inspect_observer(self.server.observer_pid, expected_identity=identity)
            if lifecycle is not None:
                state = (state or "Состояние процесса не подтверждено.") + " Последняя служебная запись: " + lifecycle["timestamp"] + ". " + lifecycle_freshness(lifecycle)
                if lifecycle.get('mode') == 'passive':
                    state += ' Режим по журналу: пассивный, без активных проверок доменов.'
                elif lifecycle.get('mode') == 'active':
                    state += ' Режим по журналу: активные проверки доменов.'
                if lifecycle.get('reason') == 'packet_rate_limit':
                    state += ' В журнале указана остановка из-за высокой частоты пакетов.'
                elif lifecycle.get('reason') == 'log_byte_limit':
                    state += ' В журнале указана остановка по лимиту размера журнала.'
                elif lifecycle.get('reason') == 'log_write_error':
                    state += ' В журнале указана остановка из-за ошибки записи.'
                elif lifecycle.get('reason') == 'control_error':
                    state += ' В журнале указана остановка из-за ошибки канала управления.'
                elif lifecycle.get('reason') == 'capture_error':
                    state += ' В журнале указана остановка из-за ошибки наблюдения за пакетами.'
                skipped = lifecycle.get('skipped_capacity')
                if skipped is not None:
                    state += (' Пропущено из-за заполнения кэша с запуска: запросов %d, ответов %d.' %
                              (skipped['queries'], skipped['dns_replies']))
                traffic = lifecycle.get('traffic_counts')
                if traffic is not None:
                    state += (' В последней служебной записи с запуска: пакетов %d, распознанных DNS-запросов %d, '
                              'DNS-ошибок %d, из них сопоставлено %d. Возможны повторы и пропуски.' %
                              (traffic['packets'], traffic['dns_queries'], traffic['dns_errors'], traffic['matched_dns_errors']))
            inventory_summary = None
            inventory_full = None
            overlap_review = None
            dns_comparison = None
            dns_answers = None
            connection_hint, connection_delta, fqdn_runtime = None, None, None
            confirmation = None
            confirmation_error = None
            managed_inspection = None
            if self.server.inventory_path is not None:
                try:
                    inventory_summary = read_inventory_summary(self.server.inventory_path)
                except (OSError, ValueError, UnicodeError, TypeError):
                    inventory_summary = False
            if self.server.inventory_full_path is not None:
                try:
                    inventory_full = read_inventory_full(self.server.inventory_full_path)
                except (OSError, ValueError, UnicodeError, TypeError):
                    inventory_full = False
            if inventory_full and search:
                try:
                    overlap_review = review_groups(inventory_full['groups'], [search])['candidates'][0]
                except ValueError:
                    pass  # Search terms and excluded .ru names remain searchable.
            if self.server.dns_result_path is not None:
                try:
                    dns_comparison = read_dns_comparison(self.server.dns_result_path)
                except (OSError, ValueError, UnicodeError, TypeError, RecursionError, OverflowError):
                    dns_comparison = False
            if self.server.dns_answers_path is not None:
                try:
                    dns_answers = read_dns_answers(self.server.dns_answers_path)
                except (OSError, ValueError, UnicodeError, TypeError):
                    dns_answers = False
            if self.server.connection_hint_path is not None:
                try:
                    connection_hint = read_connection_hint(self.server.connection_hint_path)
                except (OSError, ValueError, UnicodeError, TypeError):
                    connection_hint = False
            if self.server.connection_delta_path is not None:
                try:
                    connection_delta = read_connection_delta(self.server.connection_delta_path)
                except (OSError, ValueError, UnicodeError, TypeError, OverflowError):
                    connection_delta = False
            if self.server.fqdn_runtime_path is not None:
                try:
                    fqdn_runtime = read_fqdn_runtime(self.server.fqdn_runtime_path)
                except (OSError, ValueError, UnicodeError, TypeError, OverflowError):
                    fqdn_runtime = False
            if self.server.confirmation_path is not None:
                try:
                    confirmation = read_confirmation(self.server.confirmation_path)
                    if confirmation.get('run_incomplete'):
                        confirmation_error = confirmation['reason']
                        confirmation = None
                except (OSError, ValueError, UnicodeError, TypeError):
                    confirmation = False
            if self.server.managed_declaration_path is not None:
                try:
                    declaration = json.loads(read_bounded_file(self.server.managed_declaration_path, 65536, require_stable=True).decode('utf-8-sig'))
                    before_snapshot = load_snapshot(self.server.inventory_before_path)
                    after_snapshot = load_snapshot(self.server.inventory_full_path)
                    for snapshot in (before_snapshot, after_snapshot):
                        groups = normalize(snapshot)
                        if sum(len(group['entries']) + len(group['excluded_entries']) for group in groups.values()) > 5000:
                            raise ValueError('inventory exceeds dashboard display limit')
                    managed_inspection = inspect_managed_group(declaration, before_snapshot, after_snapshot)
                except (OSError, ValueError, UnicodeError, TypeError, OverflowError):
                    managed_inspection = False
            page = render(queue, live=True, recent_events=events, process_status=state, search=search,
                          refresh_seconds=self.server.refresh_seconds, inventory_summary=inventory_summary,
                          inventory_full=inventory_full, overlap_review=overlap_review, dns_comparison=dns_comparison,
                          dns_answers=dns_answers, control_enabled=self.server.control_dir is not None,
                          connection_hint=connection_hint, confirmation=confirmation,
                          confirmation_error=confirmation_error, managed_inspection=managed_inspection,
                          dns_overlap_enabled=bool(self.server.dns_overlap_paths and self.server.dns_overlap_resolver),
                          connection_delta=connection_delta, fqdn_runtime=fqdn_runtime)
        except (OSError, ValueError, TypeError, UnicodeError):
            link = ' <a href="/control">Остановить наблюдатель</a>' if self.server.control_dir is not None else ''
            return self.reply(503, '<meta charset="utf-8">Не удалось прочитать очередь.' + link)
        self.reply(200, page)

    def find_in_lists(self, query):
        if self.server.inventory_full_path is None:
            return self.reply(404, 'Unavailable')
        try:
            fields = parse_qsl(query, strict_parsing=True, keep_blank_values=True, max_num_fields=1) if query else []
            if fields and fields[0][0] != 'domain':
                raise ValueError('invalid filter')
            value = fields[0][1].strip() if fields else ''
            if len(value) > 253:
                raise ValueError('domain too long')
            name = value.removesuffix('.').encode('idna').decode('ascii').lower()
            if len(name) > 253:
                raise ValueError('domain too long')
            if value and not re.fullmatch(r'(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+'
                                          r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', name):
                raise ValueError('invalid domain name')
        except ValueError:
            return self.reply(400, CONTROL_STYLE + '<p>Введите доменное имя без ссылки.</p>'
                              '<a href="/find-in-lists">Вернуться к поиску</a>')
        try:
            snapshot = read_inventory_full(self.server.inventory_full_path)
        except (OSError, ValueError, TypeError, RecursionError):
            return self.reply(503, CONTROL_STYLE + '<p>Снимок списков недоступен.</p>')
        page = (CONTROL_STYLE + REVIEW_STYLE + '<h1>Поиск в списках</h1>'
                '<form method="get" action="/find-in-lists">'
                '<label>Домен <input name="domain" maxlength="253" autocomplete="off" value="' + escape(value) + '" required></label> '
                '<button>Найти</button></form><p><a href="/maintenance">К ревизии</a></p>')
        if not name:
            return self.reply(200, page)

        relations = ('Точное имя', 'Родительское правило', 'Поддомен')
        matches = []
        for group, data in snapshot['groups'].items():
            interfaces = ', '.join(sorted({dict(route)['interface'] for route in data['routes']}))
            for field, mode in (('entries', 'Включение'), ('excluded_entries', 'Исключение')):
                for entry in data[field]:
                    saved_name = entry.lower().removesuffix('.')
                    if name == saved_name:
                        relation = 0
                    elif at_or_below(name, saved_name):
                        relation = 1
                    elif at_or_below(saved_name, name):
                        relation = 2
                    else:
                        continue
                    matches.append((relation, group, entry, mode, interfaces))
        page += ('<p>Совпадений — ' + str(len(matches)) + '. Снимок от ' + escape(snapshot['created_at']) +
                 '. Таблица показывает правила из снимка.</p>')
        if matches:
            page += ('<table><thead><tr><th>Отношение</th><th>Список</th><th>Запись</th>'
                     '<th>Действие правила</th><th>Подключение списка</th></tr></thead><tbody>')
            for relation, group, entry, mode, interfaces in sorted(matches)[:80]:
                row = (relations[relation], group, entry, mode, interfaces or '—')
                page += '<tr>' + ''.join('<td>' + escape(text) + '</td>' for text in row) + '</tr>'
            page += '</tbody></table>'
        if len(matches) > 80:
            page += '<p>Показаны первые 80 записей. Уточните имя, чтобы сузить поиск.</p>'
        return self.reply(200, page)

    def address_conflicts(self, selected):
        dns_overlap_html = ''
        if self.server.dns_overlap_paths and self.server.dns_overlap_resolver:
            try:
                dns_overlap = read_dns_overlap(self.server.dns_overlap_paths, self.server.dns_overlap_resolver)
                relevant = [name for name in selected if any(at_or_below(host, name) for host in dns_overlap['domains'])]
                if relevant and dns_overlap['shared_addresses']:
                    dns_overlap_html = ('<p>В сохранённых DNS-ответах для имени, совпадающего с ' + escape(', '.join(relevant)) +
                                        ' или его поддоменом, обнаружен общий адрес с другим доменом. Возможен общий маршрут. '
                                        '<a href="/dns-overlap">Посмотреть результаты</a>. '
                                        'Текущие адреса и путь соединения не подтверждены.</p>')
            except (OSError, UnicodeError, ValueError, TypeError, OverflowError):
                dns_overlap_html = '<p>Не удалось проверить сохранённые DNS-ответы на пересечение адресов.</p>'
        runtime_overlap_html = ''
        if self.server.dns_answers_path and self.server.fqdn_runtime_path:
            try:
                dns_data = read_dns_answers(self.server.dns_answers_path)
                runtime = read_fqdn_runtime(self.server.fqdn_runtime_path)
                if any(at_or_below(dns_data['domain'], name) for name in selected):
                    addresses = set()
                    for observation in dns_data['results']:
                        try:
                            addresses.update(extract_dns_answers(dns_data, observation['resolver'])[3])
                        except ValueError:
                            continue
                    if runtime['target_address'] in addresses and runtime['matches']:
                        runtime_overlap_html = ('<p>Сохранённый DNS-ответ для ' + escape(dns_data['domain']) +
                                                ' содержит адрес, найденный в сохранённой таблице доменных маршрутов. '
                                                'Он может быть общим с другими службами. <a href="/">Посмотреть записи</a>. '
                                                'Текущие адреса и путь соединения не подтверждены.</p>')
            except (OSError, UnicodeError, ValueError, TypeError, OverflowError):
                runtime_overlap_html = '<p>Не удалось сопоставить DNS-ответ и сохранённую таблицу доменных маршрутов.</p>'
        return dns_overlap_html, runtime_overlap_html

    def site_lists(self, evidence_hash, ticket=None):
        server = self.server
        session = server.audit_session
        if not (session and session.controls and server.site_declarations):
            return self.reply(404, 'Unavailable')
        with session.lock:
            result = session.site_result
        back = '<p><a href="/maintenance">Вернуться к ревизии</a></p>'
        if (not result or result['reason'] != 'review' or result['evidence_sha256'] != evidence_hash
                or not result['finished'] <= session.clock() <= datetime.fromisoformat(result['expiry'])):
            return self.reply(409, CONTROL_STYLE + '<p>Для выбора списка требуется свежая проверка домена.</p>' + back)
        name = result['name']
        errors = (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError, OverflowError)
        try:
            session._check()
            snapshot = load_snapshot(server.inventory_full_path)
            if (snapshot_fingerprint(snapshot) != session.manual['job']['snapshot']
                    or protected_scope(name, read_protected(server.protect_file)) or service_check(name)):
                raise ValueError('snapshot or eligibility changed')
            dns_message, runtime_message = self.address_conflicts([name])
            if dns_message or runtime_message:
                return self.reply(409, CONTROL_STYLE + dns_message + runtime_message + back)
        except errors:
            return self.reply(409, CONTROL_STYLE + '<p>Сверьте снимок, личную защиту и состояние сеанса.</p>' + back)

        forms = []
        for path in server.site_declarations:
            if ticket and path != ticket[1]:
                continue
            try:
                declaration = json.loads(read_bounded_file(path, 65536, require_stable=True)
                                         .decode('utf-8-sig'), object_pairs_hook=unique_fields)
                group, interface = declaration['group'], declaration['interface']
                if group not in session.groups:
                    continue
                plan = prepare_manual_apply(snapshot, group, interface, name)
                payload = json.dumps(proposal(plan), ensure_ascii=False, indent=2)
                stamp = self.checked_evidence(payload, series_path=session.root / result['filename'],
                                              controls=(session.controls[1], session.first, session.second),
                                              declaration_path=path, now=session.clock())
                if stamp[1] != evidence_hash or stamp[2] != result['expiry']:
                    raise ValueError('evidence changed')
            except errors:
                continue
            if ticket:
                if ticket != (evidence_hash, path, stamp):
                    break
                with session.lock:
                    if session.site_result is not result:
                        break
                return self.reply(200, payload + '\n', proposal_download=True)
            token = server.site_download_forms.issue(evidence_hash, path, stamp)
            forms.append('<form method="post" action="/site-download"><input type="hidden" name="token" value="' +
                         token + '"><p>Список <strong>' + escape(group) + '</strong> · подключение <code>' +
                         escape(interface) + '</code> · после добавления ' + str(plan['rows_used'] + 1) +
                         ' из 300 строк.</p><button>Скачать предложение для ' + escape(group) + '</button></form>')
        if not forms:
            return self.reply(409, CONTROL_STYLE + '<p>Подходящий список не найден. Проверьте замеры, декларации '
                              'групп, их заполненность и историю домена.</p>' + back)
        return self.reply(200, CONTROL_STYLE + '<h1>Выбрать VPN-список</h1><p>Домен <strong>' + escape(name) +
                          '</strong>. Скачивается предложение для ручной записи через ' +
                          '<code>manual_apply.py</code>.</p>' + ''.join(forms) + back, referrer_policy='same-origin')

    def checked_evidence(self, payload, *, series_path=None, controls=None, declaration_path=None, now=None):
        from control_review import review_candidate
        server = self.server
        controls = controls or server.required_controls
        now = now or datetime.now(timezone.utc)
        data = json.loads(payload)
        name = data['domain']
        dns_record = None
        if server.dns_result_path is not None:
            dns_record = read_dns_comparison(server.dns_result_path)
            if dns_record['domain'] != name:
                dns_record = None
        if dns_record is not None:
            reason = dns_proposal_guard(dns_record, name, controls[1:], now)
            if reason:
                raise DeferredCandidate(reason)
        raw_series = read_bounded_file(series_path or server.confirmation_path, 65536, require_stable=True)
        series = json.loads(raw_series.decode('utf-8-sig'), object_pairs_hook=unique_fields)
        verdict = review_candidate(series, name, *controls, now.isoformat())
        manifest = json.loads(read_bounded_file(declaration_path or server.managed_declaration_path, 65536, require_stable=True)
                              .decode('utf-8-sig'), object_pairs_hook=unique_fields)
        first = load_snapshot(server.inventory_before_path)
        current = load_snapshot(server.inventory_full_path)
        check_proposal(current, data)
        if manifest.get('group') != data['group'] or manifest.get('interface') != data['interface']:
            raise ValueError('managed group mismatch')
        inspection = inspect_managed_candidate(manifest, first, current, name)
        if set(inspection['blockers']) - REVIEW_LIMITATIONS:
            raise ValueError('candidate requires additional checks')
        sources = []
        if not server.queue_from_log:
            queue = self.selection_queue()
            sources.append((queue, queue['candidates']))
        log_path = server.queue_path if server.queue_from_log else server.log_path
        if log_path is not None:
            raw = read_bounded_file(log_path, MAX_QUEUE_BYTES, require_stable=True)
            summary = summarize(raw.decode('utf-8').splitlines())
            sources.append((summary, summary['domains']))
        for source, rows in sources:
            if (source.get('invalid_results') or source.get('omitted_result_records')
                    or source.get('demo') or not isinstance(rows, list)):
                raise ValueError('incomplete history')
            for row in rows:
                if row['domain'].lower().rstrip('.') == name and (
                        row.get('log_time_order_uncertain') is not False
                        or row.get('clustered_failure') is not False
                        or row.get('latest_includes_2xx') is not False
                        or row.get('last_result') not in ('tcp_error', 'tls_error', 'http_issue_needs_review')):
                    raise DeferredCandidate('history')
        return (proposal_digest([manifest, first, current, data, dns_record]), hashlib.sha256(raw_series).hexdigest(),
                verdict['evidence_deadline_utc'], dns_record['source_sha256'] if dns_record else None)

    def queue_recovery(self, digest, part, index, *, confirmed=None):
        from audit_queue import published_summary
        from domain_session import site_name

        server = self.server
        session = server.audit_session
        if not (session and session.controls and server.queue_reports
                and server.inventory_full_path and server.queue_status_path):
            return self.reply(404, 'Unavailable')
        _, revision, _ = session.view()
        back = '<p><a href="/maintenance">Вернуться к ревизии</a></p>'
        try:
            session._check()
            if not session.available('recovery'):
                raise ValueError('session unavailable')
            batch, coverage, report_digest, _, protected = published_summary(
                server.inventory_full_path, server.queue_status_path, session.clock(),
                expected=digest, protect_file=server.protect_file, part=part, expected_scope=session.scope_id)
            name, state = list(batch['states'].items())[index]
            if review_outcome(batch['reason'], state, name, protected, coverage) != 'check':
                raise ValueError('row no longer eligible')
            site_name(name, session.controls[0])
            binding = (session, revision, report_digest, name)
        except (OSError, KeyError, IndexError, TypeError, ValueError, RecursionError, OverflowError):
            return self.reply(409, CONTROL_STYLE + '<p>Проверьте очередь, свежесть отчёта, защиту и контрольный сайт.</p>' + back)
        if confirmed is not None:
            if confirmed != binding or not session.request('recovery', revision, name):
                return self.reply(409, CONTROL_STYLE + '<p>Проверка сейчас недоступна. Сверьте состояние сеанса.</p>' + back)
            return self.reply(202, CONTROL_STYLE + '<p>Повторная проверка принята.</p>' + back)

        token = server.recovery_forms.issue(digest, part, index, binding)
        return self.reply(200, CONTROL_STYLE +
                          '<h1>Проверить перед исключением</h1><p>Домен <strong>' + escape(name) +
                          '</strong> из списка <code>' + escape(batch['source_group']) +
                          '</code>. Сканер сделает до трёх раундов с контрольным сайтом <code>' +
                          escape(session.controls[0]) + '</code> и сверит выходы через api.ipify.org. '
                          'Список останется без изменений.</p><form method="post" action="/queue-recovery">' +
                          '<input type="hidden" name="token" value="' + token +
                          '"><button>Подтвердить повторную проверку</button></form>' + back,
                          referrer_policy='same-origin')

    def decisions(self, digest, form=None, prior_protected=None, part=None):
        from audit_report import collect
        now = datetime.now(timezone.utc)
        if (not self.server.inventory_full_path or (part is None and not self.server.maintenance_report_path)
                or (part is not None and not (self.server.queue_reports and self.server.queue_status_path))):
            return self.reply(404, 'Unavailable')
        try:
            protected = read_protected(self.server.protect_file)
            if form is not None and protected != prior_protected:
                return self.reply(409, CONTROL_STYLE + '<p>Личная защита изменилась. Откройте решения заново.</p>')
        except (OSError, ValueError):
            return self.reply(409, CONTROL_STYLE + '<p>Проверьте файл личной защиты. Решения недоступны.</p>')
        navigation = ''
        report_digest = digest
        try:
            if part is None:
                batches, _, _, coverage = collect(self.server.inventory_full_path,
                                                  [self.server.maintenance_report_path], now, expected_hash=digest)
                batch = batches[0]
            else:
                from audit_queue import published_summary
                batch, coverage, report_digest, total, current = published_summary(
                    self.server.inventory_full_path, self.server.queue_status_path, now,
                    expected=digest, protect_file=self.server.protect_file, part=part, expected_scope=self.queue_scope())
                if current != protected:
                    raise ValueError('protection changed')
                navigation = (f'<p>Часть {part} из {total}. Можно открыть до {DECISION_FORM_LIMIT} форм в разных вкладках. '
                              'При переходе в этой же вкладке несохранённый выбор сбросится.</p>'
                              '<p>Исходный файл в папке сеанса · <code>' + escape(batch['original_report']) + '</code>.</p>'
                              '<nav class="review" aria-label="Части очереди">' +
                              ''.join(f'<a href="/queue-decisions/{digest}/{i}">{i}</a>' if i != part
                                      else f'<strong aria-current="page">{i}</strong>' for i in range(1, total+1)) +
                              '</nav>')
        except (OSError, ValueError, TypeError, RecursionError, KeyError, OverflowError):
            return self.reply(409, CONTROL_STYLE + '<p>Обновите ревизию. Результаты изменились или устарели.</p>')
        fields, choices = [], []
        for index, (domain, state) in enumerate(batch['states'].items()):
            eligible = review_outcome(batch['reason'], state, domain, protected, coverage) == 'check'
            allowed = {'k': 'keep', 'r': 'recheck'}
            if eligible:
                allowed['m'] = 'review_for_removal'
            if form is not None:
                value = form.get(str(index))
                if value not in allowed:
                    return self.reply(400, 'Invalid choice')
                choices.append(dict(domain=domain, decision=allowed[value]))
                continue
            hint = review_note(batch, domain)
            if protected_scope(domain, protected):
                hint += ' Включена личная защита.'
            hint += ' ' + ' '.join(coverage.warnings(domain))
            hint += ' ' + (service_check(domain) or '')
            repeat = ''
            if eligible and part is not None and self.server.audit_session and self.server.audit_session.controls:
                repeat = f'<a href="/queue-recovery/{digest}/{part}/{index}">Проверить перед исключением</a>'
            fields.append(f'<div class="decision-row"><label for="choice-{index}"><code>' + escape(domain) +
                          f'</code></label><select id="choice-{index}" aria-describedby="hint-{index}" name="' + str(index) +
                          '"><option value="k">Оставить в VPN</option><option value="r">Проверить позже</option>' +
                          ('<option value="m">Рассмотреть исключение</option>' if eligible else '') +
                          f'</select><small id="hint-{index}">' + escape(hint.strip()) + '</small>' + repeat + '</div>')
        if form is not None:
            if len(form) != len(choices):
                return self.reply(400, 'Invalid choice count')
            draft = dict(kind='audit-notes-v1', group=batch['source_group'], snapshot=batch['snapshot_fingerprint'],
                         report_sha256=report_digest, created_at=now.isoformat(), choices=choices,
                         network_changes=False, automatic_removal_allowed=False)
            return self.reply(200, json.dumps(draft, ensure_ascii=False, indent=2), decision_download=True, part=part)
        token = self.server.decision_forms.issue(digest, protected, part)
        return self.reply(200, CONTROL_STYLE + REVIEW_STYLE + '<h1>Решения по доменам</h1>' + navigation + maintenance_summary(batch, coverage, protected) +
                          '<p>Скачайте файл решений за 10 минут. Скачивание само по себе не запускает проверку. '
                          'Рассмотреть исключение можно после трёх успешных проверок без известных '
                          'пересечений и предупреждений о функциях сервиса. Перед изменением проверьте сам сервис.</p>'
                          '<form action="/decisions" method="post"><input type="hidden" name="token" value="' +
                          token + '">' + ''.join(fields) + '<button class="primary">Скачать решения</button></form>'
                          '<a href="/maintenance">Вернуться к ревизии</a>', referrer_policy='same-origin')

    def do_POST(self):
        if self.server.demo_mode:
            return self.reply(405, 'Read-only demo')
        if self.path == '/selection':
            return self.do_selection()
        if self.path not in ('/stop', '/pause', '/proposal', '/rehearse', '/decisions', '/session-run', '/session-stop',
                             '/session-pause', '/session-resume', '/session-site', '/site-download', '/queue-recovery'):
            return self.reply(405, 'Method not allowed')
        if not self.valid_host():
            return self.reply(400, 'Invalid host')
        if not self.authenticated():
            return self.reply(401, 'Authentication required')
        expected_origin = 'http://127.0.0.1:' + str(self.server.server_port)
        lengths = self.headers.get_all('Content-Length', [])
        if (self.headers.get_all('Transfer-Encoding', []) or len(lengths) != 1
                or not re.fullmatch(r'[0-9]{1,3}', lengths[0]) or not 1 <= int(lengths[0]) <= 256):
            return self.reply(400, 'Invalid request')
        try:
            self.connection.settimeout(3)
            raw = self.rfile.read(int(lengths[0]))
            if len(raw) != int(lengths[0]):
                raise ValueError('incomplete request')
            if (self.headers.get_all('Origin', []) != [expected_origin]
                    or self.headers.get_all('Content-Type', []) != ['application/x-www-form-urlencoded']):
                return self.reply(403, 'Invalid request')
            form = parse_qsl(raw.decode('ascii'), strict_parsing=True, max_num_fields=31 if self.path == '/decisions' else 1,
                             keep_blank_values=self.path == '/decisions')
        except (OSError, UnicodeError, ValueError):
            return self.reply(400, 'Invalid request')
        if self.path in ('/session-run', '/session-stop', '/session-site', '/session-pause', '/session-resume'):
            return self.session_action(self.path[9:], form)
        if self.path in ('/site-download', '/queue-recovery'):
            if len(form) != 1 or form[0][0] != 'token':
                return self.reply(403, CONTROL_STYLE + '<p>Заново откройте страницу подтверждения.</p>')
            if self.path == '/site-download':
                ticket = self.server.site_download_forms.take(form[0][1])
            else:
                ticket = self.server.recovery_forms.take(form[0][1])
            if self.path == '/site-download' and ticket:
                return self.site_lists(ticket[0], ticket=ticket)
            if self.path == '/queue-recovery' and ticket:
                return self.queue_recovery(*ticket[:3], confirmed=ticket[3])
            return self.reply(403, CONTROL_STYLE + '<p>Заново откройте страницу подтверждения.</p>')
        if self.path == '/decisions':
            values = dict(form)
            token = values.pop('token', '')
            pending = self.server.decision_forms.take(token) if len(form) == len(values) + 1 else None
            if not pending:
                return self.reply(403, CONTROL_STYLE + '<p>Откройте решения заново из ревизии.</p>')
            digest, protected, part = pending
            return self.decisions(digest, values, protected, part)
        if self.path == '/rehearse':
            pending, self.server.pending_rehearsal = self.server.pending_rehearsal, None
        elif self.path == '/proposal':
            pending, self.server.pending_proposal = self.server.pending_proposal, None
        elif self.path == '/pause':
            pending, self.server.pending_pause = self.server.pending_pause, None
        else:
            pending, self.server.pending_stop = self.server.pending_stop, None
        if (not pending or len(form) != 1 or form[0][0] != 'token'
                or not re.fullmatch(r'[A-Za-z0-9_-]{43}', form[0][1])
                or not secrets.compare_digest(form[0][1], pending[0])):
            return self.reply(403, 'Invalid confirmation')
        if self.path in ('/proposal', '/rehearse') and self.server.required_controls:
            try:
                if self.checked_evidence(pending[1]) != self.server.control_stamp:
                    raise ValueError('evidence changed')
            except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError, OverflowError):
                return self.reply(409, CONTROL_STYLE + '<p>Повторите сверку. Замеры или снимки изменились либо устарели.</p>')
        if self.path == '/rehearse':
            _, payload, issued = pending
            if not 0 <= time.monotonic() - issued <= 120:
                return self.reply(409, CONTROL_STYLE + '<p>Повторите предпросмотр.</p>')
            try:
                result = rehearse(load_snapshot(self.server.inventory_full_path), json.loads(payload))
            except (OSError, ValueError, UnicodeError, TypeError, RecursionError, OverflowError):
                return self.reply(409, CONTROL_STYLE + '<h1>Проверка не завершена</h1>'
                                  '<p>Проверьте снимок и доступ к временной папке. Роутер не изменён.</p>')
            return self.reply(200, CONTROL_STYLE + '<h1>Откат на копии проверен</h1><p>Домен <code>' +
                              escape(result['domain']) + '</code>, группа <code>' + escape(result['group']) +
                              '</code>.</p><ol><li>Строк до изменения — ' + str(result['before_rows']) +
                              '</li><li>После добавления — ' + str(result['added_rows']) +
                              '</li><li>После отмены — ' + str(result['restored_rows']) +
                              '</li><li>Проверены возврат записи и повторная отмена по новой квитанции.'
                              '</li></ol><p>Поля DNS совпали с исходными. Это локальная имитация. '
                              'Связь с роутером, работу прошивки и доступность сайта она не проверяет.</p>'
                              '<a href="/manual">Ввести другой домен</a>')
        if self.path == '/proposal':
            _, payload, issued = pending
            if not 0 <= time.monotonic() - issued <= 120:
                return self.reply(409, CONTROL_STYLE + '<p>Срок скачивания истёк. Повторите предпросмотр.</p>')
            return self.reply(200, payload + '\n', proposal_download=True)
        if self.path == '/pause':
            return self.request_pause(pending)
        current = self.current_control_instance()
        if current is None or (current['pid'], current['identity'], current['control_token']) != pending[1:]:
            return self.reply(409, '<meta charset="utf-8">Состояние изменилось; запрос не отправлен. <a href="/control">Проверить заново</a>')
        try:
            fd = open_control_dir(self.server.control_dir)
            try:
                request_stop(fd, current['control_token'])
            finally:
                os.close(fd)
        except (OSError, ValueError):
            return self.reply(503, '<meta charset="utf-8">Не удалось отправить запрос остановки. <a href="/control">Назад</a>')
        self.server.stop_watched = (current['pid'], current['identity'], current['control_token'])
        self.reply(200, CONTROL_STYLE + '<meta http-equiv="refresh" content="2;url=/stop-status">'
                   '<h1>Запрос отправлен</h1><p>Это ещё не подтверждение остановки. '
                   'Панель проверит журнал; VPN, DNS и маршруты не изменены.</p> '
                   '<a href="/stop-status">Проверить состояние</a>')

    def do_selection(self):
        if not self.valid_host():
            return self.reply(400, 'Invalid host')
        if not self.authenticated():
            return self.reply(401, 'Authentication required')
        lengths = self.headers.get_all('Content-Length', [])
        if (self.headers.get_all('Transfer-Encoding', []) or len(lengths) != 1
                or not re.fullmatch(r'[0-9]{1,4}', lengths[0]) or not 1 <= int(lengths[0]) <= 8192):
            return self.reply(400, 'Invalid request')
        try:
            self.connection.settimeout(3)
            raw = self.rfile.read(int(lengths[0]))
            if len(raw) != int(lengths[0]):
                raise ValueError('incomplete request')
            if (self.headers.get_all('Origin', []) != ['http://127.0.0.1:' + str(self.server.server_port)]
                    or self.headers.get_all('Content-Type', []) != ['application/x-www-form-urlencoded']):
                return self.reply(403, 'Invalid request')
            form = parse_qsl(raw.decode('ascii'), keep_blank_values=True, strict_parsing=True, max_num_fields=35)
            tokens = [value for key, value in form if key == 'token']
            names = [value for key, value in form if key == 'domain']
            passive_names = [value for key, value in form if key == 'passive']
            manual_values = [value for key, value in form if key == 'manual_domain']
            groups = [value for key, value in form if key == 'target_group']
            operation_values = [value for key, value in form if key == 'operation_result']
            limits = [value for key, value in form if key == 'limit']
            if (any(key not in ('token', 'domain', 'passive', 'manual_domain', 'limit', 'target_group', 'operation_result') for key, _ in form)
                    or len(tokens) != 1 or len(manual_values) > 1 or len(limits) > 1 or len(groups) > 1 or len(operation_values) > 1):
                raise ValueError('invalid selection')
            target_group = groups[0] if groups else ''
            operation_result = operation_values[0] if operation_values else ''
            if operation_result not in ('', 'success', 'error', 'unknown') or (operation_result and not target_group):
                raise ValueError('invalid operation result')
            if (len(target_group) > 253 or any(ord(char) < 32 or ord(char) == 127 for char in target_group)
                    or (target_group and self.server.inventory_before_path is None)):
                raise ValueError('invalid target group')
            manual = domain_name(manual_values[0]) if manual_values and manual_values[0] else None
            if not 1 <= len(names) + len(passive_names) + bool(manual) <= 30:
                raise ValueError('invalid selection')
            if operation_result and len(names) + len(passive_names) + bool(manual) != 1:
                raise ValueError('operation review requires one domain')
            limit_text = limits[0] if limits else ''
            if limit_text and (not re.fullmatch(r'[0-9]{1,5}', limit_text) or not 1 <= int(limit_text) <= 10000):
                raise ValueError('invalid limit')
            limit = int(limit_text) if limit_text else None
        except (OSError, UnicodeError, ValueError):
            return self.reply(400, CONTROL_STYLE + '<h1>Не удалось обработать выбор</h1>'
                              '<p>Выбери от 1 до 30 доменов, проверь формат и лимит. .ru, .onion и локальные адреса исключены.</p>'
                              '<a href="/selection">Назад</a>')
        nonce = self.server.pending_selection
        self.server.pending_selection = None
        if not nonce or not re.fullmatch(r'[A-Za-z0-9_-]{43}', tokens[0]) or not secrets.compare_digest(tokens[0], nonce):
            return self.reply(403, 'Invalid confirmation')
        try:
            all_names = names + passive_names + ([manual] if manual else [])
            if len(set(all_names)) != len(all_names):
                raise ValueError('duplicate domain')
            queue = self.selection_queue()
            available_passive = passive_choices(queue)
            if any(name not in available_passive for name in passive_names):
                raise ValueError('passive selection is stale or invalid')
            if not isinstance(queue.get('candidates'), list):
                raise ValueError('invalid queue')
            queue = dict(queue)
            queue['candidates'] = list(queue['candidates']) + [
                {'domain': name, 'decision': 'manual_review_only'} for name in passive_names]
            if manual:
                queue['candidates'].append({'domain': manual, 'decision': 'manual_review_only'})
            selected = make_selection(queue, all_names)
        except (OSError, UnicodeError, ValueError, TypeError):
            return self.reply(409, CONTROL_STYLE + '<h1>Выбор устарел или недопустим</h1><a href="/selection">Проверить заново</a>')
        confirmation_warning = 'Серия повторных проверок не подключена; текущий доступ выбранных доменов не проверен.'
        responded = [name for name in selected if any(
            isinstance(entry, dict) and entry.get('domain') == name and entry.get('last_result') == 'responded'
            for entry in queue['candidates'])]
        response_warning = (('В последней записи журнала зафиксирован HTTP-ответ для: ' + ', '.join(responded) +
                             '. Это историческая запись, а не проверка текущего доступа или маршрута; '
                             'возможно, сбой уже прошёл.') if responded else '')
        mixed_last_2xx = [name for name in selected if any(
            isinstance(entry, dict) and entry.get('domain') == name and entry.get('last_result') == 'http_mixed_results'
            and type(entry.get('last_attempt_http_status')) is int and 200 <= entry['last_attempt_http_status'] < 300
            for entry in queue['candidates'])]
        if mixed_last_2xx:
            response_warning += (' В последней записи были разные ответы, а последняя основная попытка получила заголовок 2xx: ' +
                                 ', '.join(mixed_last_2xx) + '. Это не подтверждает текущий доступ; проверьте снова.')
        partial = [name for name in selected if name not in responded + mixed_last_2xx and any(
            isinstance(entry, dict) and entry.get('domain') == name and entry.get('latest_includes_2xx') is True
            for entry in queue['candidates'])]
        if partial:
            response_warning += (' Среди попыток в последней записи есть ответ 2xx. Проверьте повторно до добавления — ' +
                                 ', '.join(partial) + '.')
        uncertain_order = [name for name in selected if any(
            isinstance(entry, dict) and entry.get('domain') == name and entry.get('log_time_order_uncertain') is not False
            for entry in queue['candidates'])]
        clustered = clustered_domains(queue, selected)
        if clustered:
            response_warning += (' За две минуты зафиксированы сбои нескольких доменов, включая ' +
                                 ', '.join(clustered) + '. Возможна общая проблема сети. '
                                 'Отложите добавление и повторите проверку позже.')
        if uncertain_order:
            response_warning += (' Порядок времени записей не подтверждён для: ' + ', '.join(uncertain_order) +
                                 '; последняя строка не обязательно является самой свежей проверкой.')
        if self.server.confirmation_path is not None:
            try:
                confirmation = read_confirmation(self.server.confirmation_path)
                if confirmation.get('run_incomplete'):
                    confirmation_warning = 'Серия проверок прервана; оснований для вывода нет.'
                elif confirmation['domain'] in selected:
                    if confirmation['display_stale']:
                        confirmation_warning = ('Сохранённая оценка для выбранного домена устарела или часы расходятся. '
                                                'Нужна новая проверка; доступ сейчас неизвестен.')
                    elif confirmation['state'] == 'first_interface_root_responded_latest':
                        prefix = ('В сохранённой оценке без подробностей указан HTTP 2xx '
                                  if confirmation['evidence_unavailable'] else
                                  'Последняя сохранённая проверка выбранного домена получила HTTP 2xx ')
                        confirmation_warning = (prefix + 'на первом интерфейсе. Возможно, сбой прошёл; проверь доступ заново. '
                                                'Маршрут и работа всего сервиса не подтверждены.')
                    elif confirmation['evidence_unavailable']:
                        confirmation_warning = 'У сохранённой оценки нет подробных проверок; вывод не подтверждён.'
                    elif confirmation['state'] == 'inconclusive' and confirmation.get('last_first_interface_root_2xx_at'):
                        confirmation_warning = ('В истории есть более ранний ответ 2xx на первом интерфейсе. '
                                                'Нельзя считать последующие отказы устойчивой блокировкой; '
                                                'текущий доступ и маршрут не подтверждены.')
                    elif confirmation['state'] == 'repeated_difference_manual_review':
                        confirmation_warning = ('В сохранённых проверках найдено повторяющееся отличие. '
                                                'Это повод для ручной проверки, не доказательство блокировки или маршрута.')
                    else:
                        confirmation_warning = ('Повторные проверки не дали определённого результата. '
                                                'Блокировка и фактический маршрут не подтверждены.')
                    message = persistence_message(confirmation)
                    if message:
                        confirmation_warning += ' ' + message
                    if len(selected) > 1:
                        confirmation_warning += ' Оценка относится только к ' + confirmation['domain'] + '; остальные домены отдельно не проверены.'
                else:
                    confirmation_warning = 'Подключённая серия относится к другому домену; выбранные домены по ней не проверены.'
            except (OSError, UnicodeError, ValueError, TypeError):
                confirmation_warning = 'Сохранённая оценка недоступна: актуальное состояние не проверено.'
        overlap_html = '<p>Снимок роутера не подключён; пересечения не проверялись.</p>'
        shared_warnings = []
        for name in selected:
            risk = shared_platform_scope(name)
            if risk:
                description = ('вся общая платформа' if risk['scope'] == 'whole_platform'
                               else 'поддомен общей платформы; IP могут быть общими')
                shared_warnings.append('<li>' + escape(name) + ' — ' + escape(description) + '</li>')
        shared_html = ('<p>Внимание: возможны затрагивания других сервисов; список предупреждений неполный.</p><ul>' +
                       ''.join(shared_warnings) + '</ul>') if shared_warnings else ''
        gaming_warnings = [name for name in selected if gaming_platform_scope(name)]
        gaming_html = ('<p>Игровые сервисы: по домену нельзя гарантировать, что через VPN пойдёт только вход '
                       'или проверка обновлений. Игровые соединения и общие IP нужно проверить отдельно; '
                       'список предупреждений неполный.</p><ul>' +
                       ''.join('<li>' + escape(name) + '</li>' for name in gaming_warnings) + '</ul>') if gaming_warnings else ''
        if self.server.inventory_full_path is not None:
            try:
                snapshot = read_inventory_full(self.server.inventory_full_path)
                findings = review_groups(snapshot['groups'], selected)['candidates']
                counts = ['<li>' + escape(name) + ': ' + str(len(group['entries'])) +
                          ' записей; исключений: ' + str(len(group['excluded_entries'])) + '</li>'
                          for name, group in sorted(snapshot['groups'].items())]
                projections = []
                if limit is not None:
                    for name, group in sorted(snapshot['groups'].items()):
                        estimate = capacity(group, selected, limit)
                        status = 'по оценке в пределах лимита' if estimate['fits_assumed_limit'] else 'по оценке превышают лимит'
                        projections.append('<li>' + escape(name) + ': ' + str(estimate['projected_rows']) +
                                           ' из ' + str(limit) + ' — ' + status +
                                           '; учтено исключений: ' + str(estimate['excluded_entries_counted']) + '</li>')
                lines = []
                omitted_overlaps = 0
                def brief(entries):
                    result = ', '.join(entries[:10]) or 'нет'
                    if len(entries) > 10:
                        result += ' (и ещё ' + str(len(entries) - 10) + ')'
                    return result
                for item in findings:
                    for group in item['overlaps']:
                        if len(lines) >= 100:
                            omitted_overlaps += 1
                            continue
                        detail = ('; родительские: ' + brief(group['configured_parents']) +
                                  '; дочерние: ' + brief(group['configured_children']) +
                                  '; исключения: ' + brief(group['related_exclusions']) +
                                  '; возможное совпадение суффикса без точки: ' +
                                  brief(group['possible_raw_suffix_collisions']) +
                                  '; возможное совпадение исключений без точки: ' +
                                  brief(group['possible_raw_suffix_exclusions']))
                        lines.append('<li>' + escape(item['candidate']) + ' / ' + escape(group['group']) +
                                     escape(detail) + '</li>')
                overlap_html = ('<p>Текстовые пересечения со снимком от ' + snapshot_time(snapshot['created_at']) +
                                '. Актуальный маршрут и общие IP не проверены; ограничения импорта не учтены. '
                                'Сравниваются только имена из снимка: другие сайты также могут совпадать по суффиксу.</p>' +
                                ('<ul>' + ''.join(lines) + '</ul>' if lines else '<p>Пересечений в снимке не найдено.</p>') +
                                (('<p>Дополнительно скрыто пересечений: ' + str(omitted_overlaps) + '.</p>') if omitted_overlaps else '') +
                                '<p>Размеры списков по снимку; действующие лимиты и свободные места не проверены.</p>' +
                                ('<ul>' + ''.join(counts) + '</ul>' if counts else '<p>Списков в снимке нет.</p>') +
                                (('<p>Расчёт для каждого списка отдельно по указанному лимиту; '
                                  'точные совпадения не считаются повторно.</p><ul>' + ''.join(projections) + '</ul>')
                                 if projections else ''))
            except (OSError, UnicodeError, ValueError, TypeError):
                overlap_html = '<p>Снимок недоступен или повреждён; пересечения не проверялись.</p>'
        comparison_html = ''
        if len(selected) <= 3:
            comparison_queue = {'candidates': [
                {'domain': name, 'decision': 'manual_review_only',
                 'source': ('explicit_passive_selection' if name in passive_names else
                            'explicit_user_entry' if name == manual else 'review_queue')}
                for name in selected], 'network_changes': False, 'automatically_approved': False,
                'note': 'Prepared manually; no network check or route change has been performed.'}
            comparison_html = ('<details><summary>Данные для ручного сравнения</summary>'
                               '<p>Можно сохранить этот текст в приватный JSON-файл и передать его команде '
                               'сравнения. Сохранение и сравнение панель не запускает; сравнение выполняет '
                               'реальные сетевые запросы.</p><textarea readonly rows="10" cols="60">' +
                               escape(json.dumps(comparison_queue, ensure_ascii=False, indent=2)) + '</textarea></details>')
        else:
            comparison_html = '<p>Для подготовки ручного сравнения выбери не более трёх доменов.</p>'
        self.server.pending_rehearsal = None
        self.server.pending_proposal = None
        proposal_text = None
        candidate_guard_html = ''
        if self.server.managed_declaration_path is not None and len(selected) == 1:
            try:
                declaration = json.loads(read_bounded_file(self.server.managed_declaration_path, 65536,
                                                          require_stable=True).decode('utf-8-sig'))
                candidate_snapshot = load_snapshot(self.server.inventory_full_path)
                candidate_check = inspect_managed_candidate(declaration, load_snapshot(self.server.inventory_before_path),
                                                            candidate_snapshot, selected[0])
                labels = {'candidate_already_present': 'точная запись уже присутствует',
                          'assumed_group_capacity_reached': 'достигнут предполагаемый лимит группы',
                          'candidate_overlap_review_limit_exceeded': 'проверка пересечений превысила лимит',
                          'candidate_textual_overlap_requires_review': 'найдено возможное текстовое пересечение',
                          'candidate_exclusion_requires_review': 'найдено связанное исключение',
                          'candidate_shared_platform_requires_review': 'возможна общая инфраструктура',
                          'candidate_game_scope_requires_review': 'игровые функции могут использовать общий домен',
                          'candidate_shared_ip_effects_not_verified': 'общие IP не проверены'}
                findings = [labels[code] for code in candidate_check['blockers'] if code in labels]
                base_findings = set(candidate_check['blockers']) - set(labels) - REVIEW_LIMITATIONS
                if base_findings:
                    findings.append('обнаружены дополнительные ограничения группы; нужна ручная проверка снимков и правил')
                candidate_guard_html = ('<h2>Проверка выбранного домена для предполагаемой группы</h2><p>' +
                                        escape('; '.join(findings)) + '. Данные из сохранённых снимков; '
                                        'актуальность, устройство и право управления группой не подтверждены. '
                                        'Запись не выполняется и не разрешена.</p>')
                try:
                    manual_plan = prepare_manual_apply(candidate_snapshot, declaration['group'],
                                                       declaration['interface'], selected[0])
                    used = manual_plan['rows_used']
                    projected = used if manual_plan['already_present'] else used + 1
                    candidate_guard_html += ('<p>Группа <code>' + escape(manual_plan['group']) +
                                             '</code>, интерфейс <code>' + escape(manual_plan['interface']) +
                                             '</code>. Строк с учётом исключений сейчас ' + str(used) +
                                             ', после операции ' + str(projected) + ' из 300.</p>')
                    candidate_guard_html += ('<p>Предварительный отпечаток DNS-полей сохранённого снимка: <code>' +
                                             escape(manual_plan['dns_configuration_revision']) + '</code>. ' +
                                             ('Точная запись уже присутствует. ' if manual_plan['already_present'] else '') +
                                             'Это не проверка действующей конфигурации и не запуск записи.</p>')
                    flagged = set(candidate_check['blockers']).intersection(labels) - {'candidate_shared_ip_effects_not_verified'}
                    if not (base_findings or flagged or clustered or manual_plan['already_present']):
                        proposal_text = json.dumps(proposal(manual_plan), ensure_ascii=False, indent=2)
                except RuleConflict as conflict:
                    kind = 'исключение' if conflict.excluded else 'включение'
                    candidate_guard_html += ('<p>Добавление остановлено. В группе <code>' +
                                             escape(conflict.group) + '</code> найдено ' + kind +
                                             ' <code>' + escape(conflict.entry) +
                                             '</code>. Проверьте уже действующее правило и его поддомены.</p>')
                except CapacityError:
                    candidate_guard_html += '<p>Нет свободных строк. В лимит 300 входят и исключения.</p>'
                except (ValueError, TypeError, KeyError):
                    candidate_guard_html += '<p>По сохранённому снимку план ручной записи подготовить не удалось.</p>'
            except (OSError, UnicodeError, ValueError, TypeError, OverflowError):
                candidate_guard_html = '<p>Не удалось проверить домен для предполагаемой группы; запись не разрешена.</p>'
        dns_overlap_html, runtime_overlap_html = self.address_conflicts(selected)
        verification_html = ''
        if target_group:
            try:
                before_snapshot = load_snapshot(self.server.inventory_before_path)
                after_snapshot = load_snapshot(self.server.inventory_full_path)
                for item in (before_snapshot, after_snapshot):
                    groups_snapshot = normalize(item)
                    if sum(len(g['entries']) + len(g['excluded_entries']) for g in groups_snapshot.values()) > 5000:
                        raise ValueError('inventory exceeds dashboard display limit')
                verification = verify_import(before_snapshot, after_snapshot, target_group, selected)
                result_label = ('ожидаемые изменения совпали в проверенных текстовых полях' if verification['expected_dns_lists_match']
                                else 'есть отличия от ожидаемых изменений')
                if not verification['snapshot_sources_match']:
                    result_label += '; источники снимков неизвестны или различаются'
                if not verification['snapshot_timestamps_ordered']:
                    result_label += '; порядок времени снимков не подтверждён'
                result_label += ('; ожидаемых новых записей: ' + str(len(verification['expected_additions'])) +
                                 '; уже были в исходном снимке: ' + str(len(verification['already_present_exact'])))
                if not verification['expected_additions']:
                    result_label += '; новых записей для подтверждения нет'
                if before_snapshot == after_snapshot:
                    result_label += '; снимки идентичны'
                if verification['rollback_candidates_allowed_by_snapshots']:
                    rollback_text = ('Кандидаты на удаление при ручном откате: ' +
                                     (', '.join(verification['expected_additions']) or 'нет новых записей'))
                else:
                    rollback_text = ('Кандидаты на удаление не предложены: изменения отличаются от ожидаемых '
                                     'либо источники или порядок времени снимков не подтверждены.')
                ru_label = ('; .ru в целевой группе: ' + ', '.join(verification['ru_entries_in_target'])
                            if verification['ru_entries_in_target'] else '; .ru в целевой группе не найдены')
                verification_html = ('<h2>Сверка снимков DNS-списков</h2><p>' + escape(result_label + ru_label) +
                                     '. Проверены только сохранённые снимки; порядок правил, фактический маршрут и остальные настройки '
                                     'роутера не проверены. Снимки могут отличаться от действующего состояния. '
                                     + escape(rollback_text) + ' Это не выполнение отката; проверь устройство, текущие настройки и резервную копию. '
                                     + 'Групп с DNS-маршрутами и записями .ru: ' +
                                     str(len(verification['ru_in_groups_with_dns_routes'])) +
                                     '; их интерфейсы нужно проверить отдельно.</p><details><summary>Текстовые изменения</summary><pre>' +
                                     escape(json.dumps(verification['observed_changes'], ensure_ascii=False, indent=2)) +
                                     '</pre></details>')
                if operation_result:
                    try:
                        operation = audit_mutation(before_snapshot, after_snapshot, target_group, selected[0], operation_result)
                        labels = {'post_state_unavailable': 'снимок после операции недоступен',
                                  'snapshots_not_comparable': 'источники или порядок времени снимков не подтверждены',
                                  'no_text_change_observed': 'текстовых изменений в снимке не обнаружено',
                                  'unexpected_text_changes': 'обнаружены неожиданные текстовые изменения',
                                  'expected_text_change_observed_after_success': 'в снимке видно ожидаемое изменение после ответа об успехе',
                                  'expected_text_change_observed_after_error': 'в снимке видно ожидаемое изменение несмотря на ответ об ошибке',
                                  'expected_text_change_observed_after_unknown_result': 'в снимке видно ожидаемое изменение при неизвестном ответе'}
                        verification_html += ('<h2>Разбор предполагаемой операции</h2><p>' + escape(labels[operation['state']]) +
                                              '. Это данные из файлов и указанный тобой ответ, не проверка роутера. '
                                              'Повтор команды и автоматический откат не разрешены.</p>')
                    except (ValueError, TypeError, OverflowError):
                        verification_html += '<p>Не удалось разобрать операцию; повтор команды и автоматический откат не разрешены.</p>'
            except (OSError, UnicodeError, ValueError, TypeError):
                verification_html = '<p>Не удалось сверить снимки или найти указанную группу; результат неизвестен.</p>'
        if proposal_text and self.server.dns_result_path is not None and not self.server.required_controls:
            try:
                dns_record = read_dns_comparison(self.server.dns_result_path)
                reason = dns_proposal_guard(dns_record, json.loads(proposal_text)['domain'],
                                            [i['interface'] for i in dns_record['results']], datetime.now(timezone.utc))
                if reason:
                    candidate_guard_html += '<p><strong>Перед добавлением.</strong> ' + deferred_message(reason) + '</p>'
            except (OSError, ValueError, TypeError, RecursionError, OverflowError):
                candidate_guard_html += '<p>Сравнение DNS недоступно. Проверьте имя перед ручным добавлением.</p>'
        if proposal_text and self.server.required_controls:
            self.server.control_stamp = None
            try:
                self.server.control_stamp = self.checked_evidence(proposal_text)
                _, digest, deadline, dns_digest = self.server.control_stamp
                candidate_guard_html += (
                    '<p>Строгая проверка пройдена для ручного просмотра. Причина отказа пока неизвестна.</p>'
                    '<p>Замеры действительны до <time datetime="' + deadline + '">' +
                    deadline[:19].replace('T', ' ') + ' UTC</time>. При скачивании проверим их заново.</p>'
                    '<p>SHA-256 файла парных замеров</p><code style="overflow-wrap:anywhere">' + digest + '</code>'
                    '<p>Для строгой сверки сохраните исходный файл замеров без изменений. '
                    'В команде ниже замените paired.json именем этого файла.</p>')
            except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError, OverflowError) as exc:
                proposal_text = None
                reason = str(exc) if isinstance(exc, DeferredCandidate) else ''
                candidate_guard_html += ('<p>Строгая проверка отложила заявку. ' +
                                         deferred_message(reason) + '</p>')
        if proposal_text and not dns_overlap_html and not runtime_overlap_html:
            rehearsal_token = secrets.token_urlsafe(32)
            self.server.pending_rehearsal = (rehearsal_token, proposal_text, time.monotonic())
            candidate_guard_html += (
                '<h2>Проверка на копии списка</h2><p>Будут созданы и удалены временные файлы со снимками DNS. '
                'Команды на роутер не отправляются.</p>'
                '<form method="post" action="/rehearse"><input type="hidden" name="token" value="' +
                rehearsal_token + '"><button style="background:#126654" type="submit">Проверить добавление и откат</button></form>')
            download_token = secrets.token_urlsafe(32)
            preview_command = 'python3 manual_apply.py --proposal proposal.json'
            if self.server.required_controls:
                preview_command += ' --require-controls paired.json ' + ' '.join(self.server.required_controls)
                if dns_digest:
                    preview_command += ' --require-dns comparison.json ' + dns_digest
                    candidate_guard_html += ('<p>Для сверки нужен тот же файл сравнения DNS. '
                                             'В команде он обозначен как comparison.json.</p>')
            self.server.pending_proposal = (download_token, proposal_text, time.monotonic())
            candidate_guard_html += (
                '<h2>Сверка с роутером</h2><p>Файл содержит выбранный домен и параметры группы. '
                'Ссылка действует две минуты, один раз. Храните файл локально.</p>'
                '<p>SHA-256 заявки для сравнения с результатом предварительной проверки на роутере</p>'
                '<code style="overflow-wrap:anywhere">' + proposal_digest(json.loads(proposal_text)) + '</code>'
                '<form method="post" action="/proposal"><input type="hidden" name="token" value="' +
                download_token + '"><button style="background:#126654" type="submit">Скачать proposal.json</button></form>'
                '<details><summary>Посмотреть данные и команду</summary>'
                '<p>На роутере команда <code>' + escape(preview_command) + '</code> '
                'сверит текущие поля DNS. Она не добавит домен и не подтвердит блокировку.</p>'
                '<textarea readonly rows="10" style="width:100%;box-sizing:border-box" '
                'aria-label="Данные для сверки">' + escape(proposal_text) + '</textarea></details>')
        return self.reply(200, CONTROL_STYLE + '<h1>Предпросмотр</h1><p>Проверь ширину правил и пересечения '
                          'перед ручным импортом. Настройки не изменены; файл не создан.</p>'
                          + ('<p>' + escape(confirmation_warning) + '</p>' if confirmation_warning else '')
                          + ('<p>' + escape(response_warning) + '</p>' if response_warning else '')
                          + ('<p>В выборе есть пассивные DNS-ошибки: они не подтверждают блокировку.</p>' if passive_names else '') +
                          (self.site_offer(manual) if manual and len(selected) == 1 else '') +
                          ('<p>Домен введён вручную: наблюдение или блокировка не подтверждены.</p>'
                           '<details><summary>Проверить ошибку DNS</summary>'
                           '<p>Если браузер не находит адрес сайта, начните со сравнения DNS. '
                           'Это пример команды для роутера. Укажите два интерфейса и свободные UID и GID '
                           'для окна подтверждения. Quad9 увидит проверяемое имя.</p>'
                           '<code style="overflow-wrap:anywhere">python3 dns_compare.py ' + escape(manual) +
                           ' 9.9.9.9 WAN_IF VPN_IF --secure --out comparison.json --browser-confirm '
                           '--panel-identity UID GID</code><p>Для трёх раундов добавьте --repeat. '
                           'Передайте отчёт панели через --dns-result comparison.json.</p></details>'
                           '<details><summary>Как проверить этот сайт до добавления?</summary>'
                           '<p>Для проверки из терминала замените WAN_IF и VPN_IF '
                           'именами прямого и VPN-интерфейсов, UID и GID — номерами непривилегированного '
                           'пользователя и группы. Выберите доступный контрольный сайт вместо check.example '
                           'и новое имя файла для результата.</p><code style="overflow-wrap:anywhere">'
                           'python3 confirmation_runner.py ' + escape(manual) + ' WAN_IF VPN_IF --control check.example '
                           '--persistence --context home --out paired.json --browser-confirm --panel-identity UID GID'
                           '</code><p>В одноразовом окне сверьте адреса и нажмите «Проверить сейчас». '
                           'Проверка отправит запросы с обоих подключений и может занять больше десяти минут. '
                           'Список VPN останется без изменений.</p></details>' if manual else '') +
                          self.control_notice() + '<textarea readonly rows="12" cols="60">' + escape('\n'.join(selected)) +
                          '</textarea>' + shared_html + gaming_html + overlap_html + comparison_html + candidate_guard_html + dns_overlap_html + runtime_overlap_html + verification_html +
                          '<p><a href="/selection">Назад</a></p>', referrer_policy='same-origin')


def serve_bounded(server, seconds, clock=time.monotonic):
    """Stop accepting requests at the deadline, independent of observer state."""
    deadline = clock() + seconds
    while True:
        left = deadline - clock()
        if left <= 0:
            break
        server.timeout = min(1.0, left)
        server.handle_request()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("queue", type=Path)
    parser.add_argument("--port", type=int, default=0, help="localhost port, or 0 for automatic")
    parser.add_argument("--log", type=Path, help="optional local observer log (contains private domains)")
    parser.add_argument("--from-log", action="store_true", help="treat queue input as observer log and derive a fresh review queue")
    parser.add_argument("--pid", type=int, help="optional local observer PID; process presence is not proof of activity")
    parser.add_argument("--refresh", type=int, default=0, help="optional browser refresh in seconds (30 to 300)")
    parser.add_argument("--comparison-dir", type=Path, help="optional private directory with saved comparison files")
    inventory = parser.add_mutually_exclusive_group()
    inventory.add_argument("--inventory-summary", type=Path, help="optional saved read-only router summary")
    inventory.add_argument("--inventory-full", type=Path, help="optional private full router snapshot")
    parser.add_argument("--inventory-before", type=Path, help="optional full snapshot before manual import; requires --inventory-full")
    parser.add_argument("--dns-result", type=Path, help="optional saved DNS interface comparison")
    parser.add_argument("--dns-answers", type=Path, help="optional saved DNS answer comparison")
    parser.add_argument("--connection-hint", type=Path, help="optional saved, unverified conntrack summary")
    parser.add_argument('--connection-delta', type=Path, help='optional saved, unverified conntrack delta')
    parser.add_argument('--fqdn-runtime', type=Path, help='optional saved runtime FQDN address matches')
    parser.add_argument("--confirmation", type=Path, help="optional saved, unverified confirmation review")
    parser.add_argument('--require-controls', nargs=3, metavar=('CONTEXT', 'FIRST', 'SECOND'),
                        help='restrict single proposal downloads to a recent controlled transport comparison')
    parser.add_argument('--managed-declaration', type=Path, help='optional group declaration; requires both full snapshots')
    parser.add_argument('--session-list', type=Path, action='append', default=[],
                        help='managed declaration offered after a successful site check, repeat for each group')
    receipts = parser.add_mutually_exclusive_group()
    receipts.add_argument('--addition-result', type=Path, help='trusted successful addition result for offline undo preview')
    receipts.add_argument('--removal-result', type=Path, help='trusted successful removal result for offline restore preview')
    parser.add_argument('--cleanup-review', nargs=4, metavar=('NOTES', 'CONTEXT', 'WAN', 'VPN'),
                        help='cross-check a removal decision against saved measurements and receipt')
    parser.add_argument('--cleanup-route', help='Keenetic interface corresponding to the Linux VPN device')
    parser.add_argument('--sequence-group', action='append', help='group for ordered review, repeat in order')
    parser.add_argument('--audit-session', nargs=3, metavar=('DIRECTORY', 'FIRST', 'SECOND'),
                        help='preview a fixed manual and calendar session, without starting it')
    parser.add_argument('--enable-session', metavar='DIGEST', help='allow active checks for a pinned session')
    parser.add_argument('--binding-socket', type=Path, help='optional local socket for the bounded Linux binding trial')
    parser.add_argument('--domain-checks', nargs=2, metavar=('REFERENCE', 'CONTEXT'),
                        help='opt in to confirmed individual public site checks in an audit session')
    parser.add_argument('--sequence-report', action='append', type=Path, help='ordered saved report for selected groups')
    parser.add_argument('--maintenance-report', type=Path, help='optional saved report of explicit list checks')
    parser.add_argument('--dns-overlap', type=Path, nargs=2, metavar=('FIRST', 'SECOND'), help='two saved DNS answer reports')
    parser.add_argument('--dns-overlap-resolver', help='resolver shared by the two DNS answer reports')
    parser.add_argument("--maintenance-stop-file", type=Path, help="private path matching the active scan --stop-file")
    parser.add_argument('--schedule-file', type=Path, help='optional calendar for read-only preview')
    parser.add_argument('--protect-file', type=Path, help='local protected domains for cleanup decisions')
    parser.add_argument('--queue-status', type=Path, help='optional saved queue-status.json for maintenance')
    parser.add_argument('--queue-reports', action='store_true', help='allow full verified report download for the last complete queue')
    parser.add_argument('--configuration-status', type=Path, help='optional summary from save_guard.py --out')
    parser.add_argument("--control-dir", type=Path, help="optional private directory shared with this observer for cooperative stop")
    parser.add_argument('--lifetime-seconds', type=int, default=0, help='optional 30 to 600 second dashboard lifetime')
    args = parser.parse_args()
    site_declarations = tuple(dict.fromkeys(([args.managed_declaration] if args.managed_declaration else []) + args.session_list))
    if args.session_list and not (args.audit_session and args.domain_checks and args.inventory_before):
        parser.error('--session-list requires --audit-session, --domain-checks and --inventory-before')
    if len(site_declarations) > 8:
        parser.error('select up to eight declarations for the browser')
    if args.require_controls:
        context, first, second = args.require_controls
        if (not all((args.confirmation, args.managed_declaration, args.inventory_before, args.inventory_full))
                or not re.fullmatch(r'[A-Za-z0-9_-]{1,32}', context) or first == second
                or any(not re.fullmatch(r'[A-Za-z0-9_.-]{1,15}', value) for value in (first, second))):
            parser.error('strict proposals require a confirmation, managed declaration, both snapshots, context and distinct interfaces')
    if bool(args.dns_overlap) != bool(args.dns_overlap_resolver):
        parser.error('DNS overlap requires two reports and a resolver')
    if not 0 <= args.port <= 65535:
        parser.error("invalid port")
    if args.pid is not None and not 1 <= args.pid <= 4194304:
        parser.error("invalid observer PID")
    if args.refresh != 0 and not 30 <= args.refresh <= 300:
        parser.error("refresh must be 0 or between 30 and 300 seconds")
    if args.control_dir is not None and args.log is None and not args.from_log:
        parser.error('control requires the observer log')
    if args.queue_reports and not (args.queue_status and args.inventory_full):
        parser.error('queue reports require --queue-status and --inventory-full')
    if args.configuration_status and not args.inventory_full:
        parser.error('configuration status requires --inventory-full')
    if args.inventory_before is not None and args.inventory_full is None:
        parser.error('before snapshot requires --inventory-full')
    if args.managed_declaration is not None and (args.inventory_before is None or args.inventory_full is None):
        parser.error('managed declaration requires both full snapshots')
    if args.lifetime_seconds != 0 and not 30 <= args.lifetime_seconds <= 600:
        parser.error('dashboard lifetime must be 0 or between 30 and 600 seconds')
    if (args.addition_result or args.removal_result) and not (args.inventory_before and args.inventory_full):
        parser.error('operation result requires both before and full inventory snapshots')
    if args.cleanup_route is not None and not args.cleanup_review:
        parser.error('cleanup route requires cleanup review')
    if args.cleanup_review:
        notes, context, direct, vpn = args.cleanup_review
        if (not all((notes, args.addition_result, args.maintenance_report, args.confirmation))
                or not re.fullmatch(r'[A-Za-z0-9_-]{1,32}', context) or direct == vpn
                or args.require_controls and args.require_controls != [context, direct, vpn]):
            parser.error('cleanup requires matching context, interfaces, addition result, batch and confirmation')
        if args.cleanup_route is not None:
            args.cleanup_review.append(args.cleanup_route)
    sequence = None
    if args.sequence_group or args.sequence_report:
        if not args.inventory_full or not args.sequence_group:
            parser.error('sequence preview requires --inventory-full and --sequence-group')
        try:
            sequence = sequence_preview(args.inventory_full, args.sequence_group, args.sequence_report or [])
        except (ValueError, TypeError, OSError, OverflowError, RecursionError):
            parser.error('invalid review sequence or incompatible reports')
    session = None
    if (args.enable_session is not None or args.domain_checks or args.binding_socket) and not args.audit_session:
        parser.error('--enable-session, --domain-checks and --binding-socket require --audit-session')
    if args.audit_session:
        if not sequence or args.sequence_report or args.queue_status or args.maintenance_stop_file:
            parser.error('session requires --inventory-full and --sequence-group without external queue status, pause or sequence reports')
        from audit_session import AuditSession, BindingUnavailable
        directory, first, second = args.audit_session
        try:
            session = AuditSession(args.inventory_full, directory, args.sequence_group, first, second,
                                   calendar=args.schedule_file, protect=args.protect_file, controls=args.domain_checks,
                                   binding_socket=args.binding_socket)
            if args.enable_session is None:
                print(json.dumps(session.preview(), indent=2))
                return
            from confirm_change import require_operator
            require_operator(None)
            session.arm(args.enable_session)
        except BindingUnavailable as exc:
            parser.error(str(exc) + ' Выполните trial_preflight.py --interfaces FIRST SECOND от имени пользователя панели.')
        except (OSError, ValueError, TypeError, RecursionError, OverflowError):
            parser.error('check session plan, private directory, schedule, interfaces and non-root interactive Linux terminal')
        args.queue_status = session.root / 'queue-status.json'
        args.queue_reports = True
        sequence = None
    server = Dashboard(args.queue, args.port, args.log, args.pid, args.from_log, args.refresh, args.comparison_dir, args.inventory_summary, args.inventory_full, args.dns_result, args.dns_answers, args.control_dir, args.inventory_before, args.connection_hint, args.confirmation, args.managed_declaration, args.maintenance_report, args.dns_overlap, args.dns_overlap_resolver, args.connection_delta, args.fqdn_runtime, args.maintenance_stop_file)
    server.required_controls = args.require_controls
    server.addition_result_path = args.addition_result
    server.removal_result_path = args.removal_result
    server.cleanup_review = args.cleanup_review
    server.sequence_preview = sequence
    server.queue_status_path = args.queue_status
    server.queue_reports = args.queue_reports
    server.configuration_status_path = args.configuration_status
    server.protect_file = args.protect_file
    server.calendar_path = args.schedule_file
    server.audit_session = session
    server.site_declarations = site_declarations if session and session.controls else ()
    print("Local dashboard: http://127.0.0.1:%d/" % server.server_port, flush=True)
    print("127.0.0.1 is the device running this panel; another device needs a secured SSH tunnel.", flush=True)
    if args.control_dir is not None:
        print("Emergency control: http://127.0.0.1:%d/control" % server.server_port, flush=True)
    print("Login: viewer", flush=True)
    print("Session password: " + server.password, flush=True)
    print("Only use on a trusted computer. Stop with Ctrl+C.", flush=True)
    try:
        if session:
            print("Audit session: http://127.0.0.1:%d/maintenance" % server.server_port, flush=True)
            session.start()
        if args.lifetime_seconds:
            serve_bounded(server, args.lifetime_seconds)
        else:
            server.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        if session:
            session.close()


if __name__ == "__main__":
    main()

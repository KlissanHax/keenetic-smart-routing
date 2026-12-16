"""Render a private, offline HTML preview of an existing review queue."""
import argparse
from html import escape
import json
from pathlib import Path
from domain_policy import excluded_from_vpn
from inventory_audit import audit_groups
from inventory_diff import read_bounded_file
from private_file import write_private_new

SIGNAL_LABELS = {
    "http_access_denied": "Отказ HTTP (403/451)",
    "http_mixed_results": "Разные ответы HTTP в одной проверке — требуется повторная проверка",
    "http_server_or_rate_error": "Ответ HTTP 429/5xx — проверить",
    "http_client_error": "Другой ответ HTTP 4xx — проверить",
    "response_status_unknown": "Ответ без подтверждённого HTTP-статуса",
    "http_redirect_or_probe_incomplete": "Проверка перенаправления не завершена",
    "dns_error": "Ошибка DNS",
    "dns_address_limit": "Слишком много DNS-адресов; проверка пропущена",
    "dns_suspicious_answer": "Подозрительный ответ DNS",
    "tls_error": "Ошибка TLS или сертификата",
    "tcp_error": "Ошибка соединения TCP",
    "http_issue_needs_review": "Проблема HTTP",
    "needs_review": "Причина не определена",
    "responded": "Получен ответ",
    "legacy_ok_http_status_unknown": "Старая запись без HTTP-статуса",
    "not_public_skipped": "Непубличный адрес пропущен",
}
MAX_QUEUE_BYTES = 5 * 1024 * 1024
HINT_LABELS = {
    "repeated_difference_review_manually": "Повторяется различие — проверить вручную",
    "insufficient_evidence": "Недостаточно данных",
    "inconsistent_or_incomplete": "Результаты различаются или проверка прервана",
    "redirect_requires_separate_check": "Нужно отдельно проверить перенаправление",
    "no_matching_pattern": "Повторяемое различие не выявлено",
}


def text(value):
    value = str(value)
    if len(value) > 4000:
        value = value[:4000] + '… (обрезано)'
    return escape(value, quote=True)


def comparison_text(comparison):
    if not isinstance(comparison, dict):
        return "Не выполнялось"
    hint = comparison.get("review_hint", "не выполнялось")
    lines = [HINT_LABELS.get(str(hint), str(hint))]
    if comparison.get('error') == 'TimeoutExpired':
        lines[0] = 'Истекло время всей проверки. Нельзя определить, на каком этапе возникла задержка.'
    elif comparison.get('error') is not None:
        lines[0] = 'Не удалось завершить сравнение. Для вывода о доступности данных недостаточно.'
    started_at = comparison.get('started_at')
    lines.append('начало по часам устройства: ' + started_at if isinstance(started_at, str) and len(started_at) <= 40 else 'время проверки не указано')
    target = comparison.get('target_address')
    if isinstance(target, str) and len(target) <= 45:
        lines.append('проверенный адрес: ' + target)
    dns_route = comparison.get('dns_route')
    if dns_route == 'system_default_unverified':
        lines.append('адрес получен через системный DNS; его маршрут не проверен')
    elif dns_route == 'target_address_explicit':
        lines.append('адрес указан вручную')
    observations = comparison.get("observations", [])
    if not isinstance(observations, list):
        return lines[0]
    paths = observations[:2]
    if any(isinstance(obs, dict) and obs.get('error') == 'BindingUnverified' for obs in paths):
        lines[0] = 'Привязку соединения к интерфейсу проверить не удалось. Повторите проверку на совместимой системе.'
    elif any(isinstance(obs, dict) and obs.get('egress_stable') is False for obs in paths):
        lines[0] = 'Внешний IP изменился во время проверки. Сравнение ненадёжно.'
    elif comparison.get('egress_distinct') is False:
        lines[0] = 'Оба интерфейса показали один внешний IP. Проверьте разделение маршрутов.'
    elif (comparison.get('egress_distinct') is True and len(paths) == 2
          and all(isinstance(obs, dict) and obs.get('egress_stable') is True for obs in paths)):
        lines.append('Контрольные выходы различались. Маршрут к сайту отдельно не подтверждён.')
    has_rate_limit = any(isinstance(obs, dict) and isinstance(obs.get('attempts'), list)
                         and any(isinstance(a, dict) and a.get('http_status') == 429
                                 for a in obs['attempts'][:3]) for obs in observations[:2])
    for item in observations[:2]:
        if not isinstance(item, dict):
            continue
        attempts = item.get("attempts", [])
        if not isinstance(attempts, list):
            continue
        values = []
        for attempt in attempts[:3]:
            if not isinstance(attempt, dict):
                continue
            value = str(attempt.get("http_status", attempt.get("error", "нет результата")))
            elapsed = attempt.get('elapsed_ms')
            if isinstance(elapsed, int) and not isinstance(elapsed, bool) and 0 <= elapsed <= 3600000:
                value += ' (' + str(elapsed) + ' мс)'
            values.append(value)
        if values:
            lines.append(str(item.get("interface", "интерфейс")) + ": " + ", ".join(values))
        elif item.get('error') == 'RateLimited' and has_rate_limit:
            lines.append(str(item.get('interface', 'интерфейс')) + ': пропущен после ответа 429')
    return "; ".join(lines)


def history_html(candidate):
    phases = candidate.get('phases')
    if not isinstance(phases, list) or not 1 <= len(phases) <= 5:
        return ''
    lines = []
    for row in phases:
        if not isinstance(row, dict):
            return ''
        start, end = row.get('start'), row.get('end')
        outcome, status, count = row.get('result'), row.get('status'), row.get('count')
        if (not isinstance(outcome, str) or outcome not in SIGNAL_LABELS
                or not all(isinstance(t, str) and 1 <= len(t) <= 40 for t in (start, end))
                or type(count) is not int or not 1 <= count <= 1000000
                or status is not None and (type(status) is not int or not 100 <= status <= 599)):
            return ''
        when = start if start == end else start + ' — ' + end
        lines.append('<li><small>' + text(when) + '</small><br>' + text(SIGNAL_LABELS[outcome]) +
                     (' · HTTP ' + str(status) if status else '') +
                     (' × ' + str(count) if count > 1 else '') + '</li>')
    note = 'Ранние изменения скрыты. ' if candidate.get('phases_truncated') else ''
    if candidate.get('log_time_order_uncertain') is not False:
        note += 'Показан порядок строк файла. Время ненадёжно. '
    return ('<details><summary>История ответов</summary><ol>' + ''.join(lines) +
            '</ol><small>' + note + 'Код HTTP относится к последней основной попытке. Маршрут не проверен.</small></details>')


def persistence_message(confirmation):
    if confirmation.get('display_stale') or confirmation.get('evidence_unavailable'):
        return ''
    control = confirmation.get('control_state')
    if control:
        return {
            'recovery_manual_review': 'Сайт и контрольный адрес ответили три раза на обоих подключениях. Перед удалением проверьте нужную функцию без VPN. Список не изменён.',
            'recovery_timing_invalid': 'Проверки устарели или интервалы не совпали. Повторите проверку, пока оставьте запись.',
            'recovery_incomplete': 'Проверка доступности не завершена. Оставьте запись в списке VPN.',
            'recovery_inconclusive': 'Стабильный доступ не подтверждён. Оставьте запись в списке VPN.',
            'control_unhealthy': 'Отложите изменение. Контрольный сайт тоже дал сбой. Проверьте сеть и VPN.',
            'missing_paired_controls': 'Не хватает контрольных замеров рядом с каждой попыткой. Отложите изменение.',
            'invalid_control_time': 'Проверьте часы устройства. Контрольный замер датирован будущим.',
            'sensitive_scope_review': 'Проверьте назначение адреса вручную. Возможен общий хостинг или игровой трафик.',
            'transport_review': 'Контрольный сайт отвечал по обоим путям. Повторяется сетевая ошибка у проверяемого сайта. Причина неизвестна.',
            'http_policy_review': 'Контрольный сайт отвечал. Повторяется HTTP-отказ у проверяемого сайта. Возможны ограничения самого сервиса.',
            'first_interface_responded': 'Первый интерфейс снова получил ответ. Изменение отложено.',
            'insufficient_target_evidence': 'Для вывода недостаточно сопоставимых свежих проверок.',
        }.get(control, 'Проверьте контрольные замеры вручную.')
    labels = {
        'insufficient_samples': 'Для оценки устойчивости нужны три сравнения.',
        'too_close': 'Попытки слишком близки. Нужен интервал не менее пяти минут и не короче выбранного.',
        'repeat_after_delay': 'Для оценки устойчивости нужна свежая серия.',
        'persistent_http_denial': 'Повторяется HTTP-отказ. Возможны ограничения самого сервиса. Причина не подтверждена.',
        'persistent_transport_failure': 'Устойчивое различие соединений. Сначала исключите общий сбой сети и проверьте маршрут.',
    }
    return labels.get(confirmation.get('persistence_hint'), '')


def render(queue, live=False, recent_events=None, process_status=None, search="", refresh_seconds=0, inventory_summary=None, inventory_full=None, overlap_review=None, dns_comparison=None, dns_answers=None, control_enabled=False, connection_hint=None, confirmation=None, confirmation_error=None, managed_inspection=None, dns_overlap_enabled=False, connection_delta=None, fqdn_runtime=None):
    if not isinstance(queue, dict) or not isinstance(queue.get("candidates"), list):
        raise ValueError("expected a review queue")
    candidates = queue["candidates"]
    if len(candidates) > 5000 or any(not isinstance(c, dict) for c in candidates):
        raise ValueError("invalid or oversized queue")
    candidates = [c for c in candidates if not excluded_from_vpn(c.get("domain"))]
    if not isinstance(search, str) or len(search) > 100 or any(ord(ch) < 32 or ord(ch) == 127 for ch in search):
        raise ValueError("invalid search")
    if (not isinstance(refresh_seconds, int) or isinstance(refresh_seconds, bool)
            or (refresh_seconds != 0 and not 30 <= refresh_seconds <= 300) or (refresh_seconds and not live)):
        raise ValueError("invalid refresh interval")
    total_candidates = len(candidates)
    if search:
        candidates = [c for c in candidates if search.casefold() in str(c.get("domain", "")).casefold()]
    display_truncated = len(candidates) > 1000
    candidates = candidates[:1000]
    invalid_results = queue.get("invalid_results", 0)
    if not isinstance(invalid_results, int) or isinstance(invalid_results, bool) or invalid_results < 0:
        raise ValueError("invalid result count")
    omitted_results = queue.get('omitted_result_records', 0)
    if not isinstance(omitted_results, int) or isinstance(omitted_results, bool) or omitted_results < 0:
        raise ValueError('invalid omitted result count')
    invalid_passive = queue.get('invalid_passive_replies', 0)
    if not isinstance(invalid_passive, int) or isinstance(invalid_passive, bool) or invalid_passive < 0:
        raise ValueError('invalid passive count')
    invalid_seen = queue.get('invalid_seen', 0)
    if not isinstance(invalid_seen, int) or isinstance(invalid_seen, bool) or invalid_seen < 0:
        raise ValueError('invalid observed count')
    rows = []
    for candidate in candidates:
        counts = candidate.get("all_results", {})
        signals = "; ".join(SIGNAL_LABELS.get(str(k), str(k)) + ": " + str(v)
                            for k, v in sorted(counts.items())) if isinstance(counts, dict) else "Нет данных"
        passive = candidate.get('passive_dns_replies')
        if isinstance(passive, dict):
            # Only known labels are rendered; they are observations, not proof.
            details = [label + ': ' + str(passive[label]) for label in ('A NXDOMAIN', 'AAAA NXDOMAIN', 'A SERVFAIL', 'AAAA SERVFAIL')
                       if isinstance(passive.get(label), int) and not isinstance(passive.get(label), bool) and 0 < passive[label] <= 5000]
            if details:
                signals += '; DNS-ответы без подтверждения: ' + ', '.join(details)
        comparison = candidate.get("comparison")
        latest = candidate.get("last_result")
        latest_text = (SIGNAL_LABELS.get(str(latest), str(latest)) + "; " if latest else "")
        last_status = candidate.get('last_attempt_http_status')
        if isinstance(last_status, int) and not isinstance(last_status, bool) and 100 <= last_status <= 599:
            latest_text += 'последняя основная попытка в записи: HTTP ' + str(last_status) + ' (только заголовок); '
        first = candidate.get('first_observed')
        if isinstance(first, str) and len(first) <= 40:
            latest_text = 'первая запись: ' + first + '; последняя: ' + latest_text
        order_warning = ('; порядок времени не подтверждён'
                         if candidate.get('log_time_order_uncertain') is not False else '')
        if candidate.get('clustered_failure') is True:
            order_warning += '; сбои нескольких доменов за 2 минуты — сначала проверить сеть'
        cells = [candidate.get("domain", ""), signals, comparison_text(comparison),
                 latest_text + str(candidate.get("last_observed", "")) + order_warning]
        rows.append("<tr>" + "".join("<td>" + text(cell) + "</td>" for cell in cells[:-1]) +
                    "<td>" + text(cells[-1]) + history_html(candidate) + "</td></tr>")
    body = "\n".join(rows) if rows else '<tr><td colspan="4">Нет случаев для просмотра</td></tr>'
    if live:
        state = process_status or "Состояние процесса сканера не определяется."
        source_description = "Очередь перечитывается при обновлении страницы. " + text(state)
    else:
        source_description = "Это локальный снимок, а не текущее состояние сканера."
    search_form = ('<form method="get" action="/"><label for="q">Поиск по домену, спискам и журналу</label> '
                   '<input id="q" name="q" maxlength="100" value="' + text(search) + '"> '
                   '<button type="submit">Найти</button></form>') if live else ""
    control_link = ('<p><a href="/control">Остановить наблюдатель</a> — потребуется подтверждение.</p>'
                    if live and control_enabled else '')
    selection_link = ('<p><a href="/selection">Выбрать домены для предварительного просмотра</a></p>'
                      if live and queue.get('demo') is not True else '')
    if live and queue.get('demo') is not True:
        selection_link += '<p><a href="/manual">Ввести домен вручную</a> — пока только предварительный просмотр.</p>'
    if live and inventory_full:
        selection_link += ('<p><a href="/maintenance">Подготовить ревизию списков</a> '
                           '— только просмотр сохранённого снимка, без сетевых проверок.</p>')
    if live and dns_overlap_enabled:
        selection_link += '<p><a href="/dns-overlap">Пересечение сохранённых DNS-ответов</a></p>'
    partial_note = ('<p>История ограничена концом журнала: старые события не учтены.</p>'
                    if queue.get("partial_history") is True else "")
    comparison_note = ""
    counts = queue.get("comparison_import")
    if isinstance(counts, dict) and all(isinstance(counts.get(k), int) and not isinstance(counts.get(k), bool)
                                        and 0 <= counts[k] <= 100 for k in ("attached", "unmatched", "excluded")):
        comparison_note = ('<p>Локальные сравнения: прикреплено %d, нет в очереди %d, исключено %d. '
                           'Сеть и маршруты панель не проверяла.</p>' %
                           (counts["attached"], counts["unmatched"], counts["excluded"]))
    if queue.get("comparison_error") is True:
        comparison_note = '<p>Не удалось прочитать сравнения; очередь показана без новых данных из каталога.</p>'
    refresh_meta = ('<meta http-equiv="refresh" content="%d">' % refresh_seconds) if refresh_seconds else ""
    refresh_note = ('<p>Автообновление каждые %d секунд. Наблюдатель не запускается из панели.</p>' % refresh_seconds) if refresh_seconds else ""
    events_section = ""
    managed_section = ''
    if managed_inspection is False:
        managed_section = '<section><h2>Проверка отдельной группы</h2><p>Не удалось прочитать данные; состояние не подтверждено.</p></section>'
    elif managed_inspection is not None:
        labels = {'running_snapshot_sources_unverified': 'источники не указывают на работающую конфигурацию',
                  'snapshot_time_order_unverified': 'порядок времени снимков не подтверждён',
                  'configuration_changed_between_snapshots': 'между снимками обнаружены изменения',
                  'declared_group_not_in_snapshot': 'группа отсутствует во втором снимке',
                  'declared_entries_differ': 'записи группы отличаются от описания',
                  'group_has_exclusions_requiring_review': 'в группе есть исключения, требуется проверка',
                  'declared_interface_not_unique': 'выбранный интерфейс не является единственным в правиле',
                  'cross_group_review_limit_exceeded': 'текстовая проверка пересечений превышает допустимый объём',
                  'cross_group_textual_overlap': 'есть возможные текстовые пересечения с другими группами',
                  'cross_group_ip_entries_not_checked': 'пересечения с IP-адресами и подсетями в других группах не проверены',
                  'declaration_ownership_not_verified': 'право управления группой не подтверждено',
                  'snapshot_authenticity_and_freshness_not_verified': 'подлинность и актуальность снимков не подтверждены',
                  'snapshot_device_identity_not_verified': 'не подтверждено, что оба снимка сняты с одного роутера',
                  'route_order_and_packet_path_not_verified': 'порядок правил и путь пакетов не проверены',
                  'backup_and_rollback_not_verified': 'резервная копия и откат не проверены',
                  'automatic_write_not_implemented': 'автоматическая запись ещё не реализована'}
        blockers = ''.join('<li>' + text(labels.get(code, 'неизвестное ограничение')) + '</li>'
                           for code in managed_inspection['blockers'])
        managed_section = ('<section><h2>Проверка отдельной группы</h2><p>По сохранённым файлам: заявлено записей '
                           + str(managed_inspection['declaration_entries']) + ', отсутствует '
                           + str(managed_inspection['missing_entries']) + ', лишних '
                           + str(managed_inspection['extra_entries']) + '. '
                           + ('Два снимка совпадают в проверенных текстовых полях. '
                              if managed_inspection['snapshots_textually_equal'] else
                              'Снимки различаются в проверенных текстовых полях. ')
                           + 'Запись настроек недоступна.</p><ul>'
                           + blockers + '</ul><p>Это не подтверждение права управления или состояния роутера.</p></section>')
    connection_section = ''
    confirmation_section = ''
    if confirmation_error is not None:
        reasons = {'IncomparableComparisons': 'адрес назначения или интерфейсы изменились',
                   'ControlUnavailable': 'нет успешной контрольной проверки по двум путям. Проверьте сеть и доступность контрольного сайта',
                   'control_rate_limit': 'контрольный сайт ограничил частоту запросов (HTTP 429). Повторите серию позже',
                   'control_paths': 'не удалось подтвердить два разных стабильных выхода для контрольного сайта. Проверьте подключения',
                   'control_server': 'контрольный сайт вернул ошибку HTTP 5xx. Повторите серию позже',
                   'control_denied': 'контрольный сайт отказал в доступе (HTTP 403 или 451). Выберите другой контрольный сайт',
                   'incompatible_control': 'контрольные замеры несопоставимы с основной серией',
                   'TimeoutExpired': 'сравнение превысило ограничение времени',
                   'monotonic_clock_changed': 'часы ожидания изменились',
                   'OSError': 'ошибка запуска или выполнения проверки',
                   'ValueError': 'результат проверки оказался некорректным', 'other': 'неизвестная ошибка'}
        confirmation_section = ('<section><h2>История проверок</h2><p>Серия прервана: ' +
                                text(reasons.get(confirmation_error, 'неизвестная ошибка')) +
                                '. Оснований для вывода нет; маршруты не менялись.</p></section>')
    elif confirmation is False:
        confirmation_section = '<section><h2>История проверок</h2><p>Не удалось прочитать оценку.</p></section>'
    elif confirmation is not None:
        labels = {'first_interface_root_responded_latest': 'Последний запрос через первый интерфейс получил ответ 2xx',
                  'repeated_difference_manual_review': 'Повторяющееся отличие — только для ручной проверки',
                  'waiting_for_spacing': 'Недостаточно проверок или времени между ними',
                  'inconclusive': 'Недостаточно сопоставимых данных',
                  'inconclusive_future_timestamp': 'Время проверки позже часов устройства',
                  'stale_history': 'На момент оценки данные уже устарели'}
        label = ('Сохранённая оценка устарела или часы расходятся' if confirmation.get('display_stale') else
                 'Исходные сравнения отсутствуют — вывод не проверен' if confirmation.get('evidence_unavailable') else
                 labels[confirmation['state']])
        failure = {'http_denied': 'HTTP-отказ', 'transport_error': 'ошибка соединения'}.get(confirmation.get('failure_kind'))
        confirmation_section = ('<section><h2>История проверок</h2><p>' + text(confirmation['domain']) + ': ' +
                                text(label) + ' ' + text(persistence_message(confirmation)) + ('. Тип наблюдения: ' + text(failure) if failure else '') +
                                ('. Общий адрес назначения: ' + text(confirmation['target_address'])
                                 if confirmation.get('target_address') else '. Адрес назначения не указан') +
                                '. Первый интерфейс: ' + text(confirmation['first_interface']) +
                                '; второй: ' + text(confirmation['second_interface']) + '. Записей: ' +
                                str(confirmation['comparison_count']) + '; последняя: ' + text(confirmation['latest_started_at']) +
                                ('. Пользовательская метка сети: ' + text(confirmation['context_label'])
                                 if confirmation.get('context_label') else '. Метка сети не задана') +
                                ('. Последний ответ 2xx на первом интерфейсе: ' + text(confirmation['last_first_interface_root_2xx_at'])
                                 if confirmation.get('last_first_interface_root_2xx_at') else '. Ответ 2xx на первом интерфейсе в истории не указан') +
                                ('. Рекомендуемое время следующей проверки не ранее ' + text(confirmation['display_next_check']) +
                                 '; автоматически она не запустится' if confirmation.get('display_next_check') else '') +
                                '.</p><p>Данные из сохранённого файла, путь целевого соединения и причина ошибки не подтверждены. '
                                'Одинаковые имена интерфейсов не доказывают, что записи сделаны в одной сети; '
                                'их роли также не проверены. Ответ страницы не гарантирует работу всего сервиса; маршруты не менялись.</p>')
        if confirmation.get('evidence_unavailable'):
            confirmation_section += '<p>Исходные сравнения отсутствуют; проверить вывод по этому файлу невозможно.</p>'
        evidence = confirmation.get('evidence')
        if isinstance(evidence, list):
            outcome_labels = {'root_2xx': 'ответ 2xx', 'http_denied': 'HTTP-отказ',
                              'transport_error': 'ошибка соединения', 'unknown': 'неопределённо'}
            rows = []
            for item in evidence[:20]:
                statuses = item['second_statuses']
                second = ', '.join(map(str, statuses)) if statuses else 'нет сопоставимого ответа'
                egress = {True: 'различались', False: 'не различались', None: 'не определены'}[item['egress_distinct']]
                errors = {'TimeoutError': 'тайм-аут', 'ConnectionResetError': 'сброс соединения',
                          'ConnectionAbortedError': 'соединение прервано', 'BrokenPipeError': 'канал закрыт',
                          'SSLError': 'ошибка TLS', 'SSLCertVerificationError': 'ошибка проверки сертификата'}
                first = outcome_labels[item['first_outcome']]
                if item.get('first_statuses'):
                    first += ' (' + ', '.join(map(str, item['first_statuses'])) + ')'
                if item.get('first_error_types'):
                    first += ' (' + ', '.join(errors[value] for value in item['first_error_types']) + ')'
                rows.append('<li>' + text(item['started_at']) + ': первый — ' +
                            text(first) + '; второй — ' + text(second) +
                            '; контрольные выходы — ' + text(egress) + '</li>')
            confirmation_section += ('<details><summary>Отдельные проверки</summary><ul>' + ''.join(rows) + '</ul>' +
                                     ('<p>Показаны только первые 20 записей.</p>' if len(evidence) > 20 else '') + '</details>')
        for reference in confirmation.get('references', [])[:2]:
            controls = []
            for item in reference['evidence'][-3:]:
                values = [', '.join(map(str, item[key])) if item[key] else 'нет сопоставимого ответа'
                          for key in ('first_statuses', 'second_statuses')]
                controls.append('<li>' + text(item['started_at']) + ' · первый путь — ' + text(values[0]) +
                                ' · второй — ' + text(values[1]) + '</li>')
            confirmation_section += ('<details><summary>Контрольный сайт · ' + text(reference['domain']) +
                                     '</summary><p>До трёх последних замеров. Указаны коды HTTP.</p><ul>' +
                                     ''.join(controls) + '</ul></details>')
        confirmation_section += '</section>'
    if connection_hint is False:
        connection_section = '<section><h2>Сводка соединений</h2><p>Не удалось прочитать сводку.</p></section>'
    elif connection_hint is not None:
        lines = ['<li>' + text(label) + ': соединений ' + str(item['flows']) +
                 ', байт ответа за время соединений ' + str(item['reply_bytes_lifetime']) + '</li>'
                 for label, item in sorted(connection_hint['matched_by_translation'].items())]
        created = connection_hint.get('created_at')
        when = ('Время создания сводки по часам устройства: ' + text(created) + '. ' if isinstance(created, str)
                else 'Время создания сводки не указано. ')
        connection_section = ('<section><h2>Сохранённая сводка соединений</h2><p>' + when +
                              'Давность исходного снимка не подтверждена. '
                              'Метки и адреса интерфейсов заданы пользователем и не проверялись. '
                              'Совпадение NAT — косвенный признак, маршрут и сервис не подтверждены. '
                              'Счётчики накопительные, не скорость; отсутствующие записи не доказывают отсутствие трафика.</p>'
                              '<ul>' + ''.join(lines) + '</ul><p>Без совпадения: ' + str(connection_hint['unmatched_flows']) +
                              '; неоднозначных: ' + str(connection_hint['ambiguous_flows']) +
                              '; неполных или слишком длинных записей: ' + str(connection_hint['malformed_entries']) + '.</p></section>')
    if connection_delta is False:
        connection_section += '<section><h2>Сравнение соединений</h2><p>Не удалось прочитать сравнение.</p></section>'
    elif connection_delta is not None:
        lines = ['<li>' + text(label) + ': ' + str(rate) + ' бит/с, сопоставленных соединений: ' +
                 str(connection_delta['matched_flows'][label]) + '</li>'
                 for label, rate in sorted(connection_delta['matched_reply_bits_per_second'].items())]
        connection_section += ('<section><h2>Сравнение сохранённых соединений</h2><p>Интервал в отчёте: ' +
                               text(connection_delta['interval_seconds_supplied']) + ' с. Учтены только соединения, '
                               'найденные в обоих снимках. Метки, интервал, фактический маршрут и полнота не проверены.</p>' +
                               '<ul>' + ''.join(lines) + '</ul><p>Новых соединений: ' + str(connection_delta['new_flows']) +
                               ', завершившихся: ' + str(connection_delta['ended_flows']) +
                               ', уменьшений счётчика: ' + str(connection_delta['counter_decreases']) +
                               ', без определённой метки: ' + str(connection_delta['unclassified_matched_flows']) +
                               ', повреждённых записей: ' + str(sum(connection_delta['malformed_lines'])) + '.</p></section>')
    if fqdn_runtime is False:
        connection_section += '<section><h2>Кэш доменных маршрутов</h2><p>Не удалось прочитать результат.</p></section>'
    elif fqdn_runtime is not None:
        matches = fqdn_runtime['matches']
        lines = ['<li>' + text(item['domain']) + ' — список ' + text(item['group']) +
                 (', родитель ' + text(item['parent']) if item['parent'] else '') +
                 (', политика ' + text(item['policy']) if item['policy'] else '') + '</li>' for item in matches[:20]]
        connection_section += ('<section><h2>Сохранённая проверка кэша доменных маршрутов</h2><p>Время отчёта: ' +
                               text(fqdn_runtime['created_at']) + ', адрес ' + text(fqdn_runtime['target_address']) +
                               '. Записи могли измениться, а маршрут соединения не проверен. '
                               'Отсутствие совпадений не исключает общего адреса.</p><ul>' + ''.join(lines) +
                               '</ul><p>Всего совпадений в отчёте: ' + str(fqdn_runtime['total_matches']) +
                               ', повреждённых записей: ' + str(fqdn_runtime['malformed_matching_or_address_lines']) + '.</p>' +
                               ('<p>Показаны первые 20 совпадений.</p>' if fqdn_runtime['total_matches'] > 20 else '') + '</section>')
    observed_section = ''
    observed = queue.get('observed_domains', [])
    if not isinstance(observed, list) or len(observed) > 1000:
        raise ValueError('invalid observed domain list')
    if observed:
        lines = []
        for item in observed:
            if (not isinstance(item, dict) or not isinstance(item.get('domain'), str) or len(item['domain']) > 253
                    or not isinstance(item.get('last'), str) or len(item['last']) > 40
                    or not isinstance(item.get('count'), int) or isinstance(item['count'], bool)
                    or not 1 <= item['count'] <= 1000000):
                raise ValueError('invalid observed domain')
            if search and search.casefold() not in item['domain'].casefold():
                continue
            lines.append(text(item['domain']) + ' — ' + str(item['count']) + '; ' + text(item['last']))
        observed_section = ('<section><h2>Замеченные домены</h2><p>Это история DNS-запросов, включая .ru; '
                            'запись не означает ошибку или блокировку и не является предложением для VPN.</p><pre>' +
                            '\n'.join(lines) + '</pre>' +
                            ('<p>Показана только часть имён.</p>' if queue.get('observed_truncated') is True else '') + '</section>')
    passive_section = ''
    passive_items = queue.get('passive_dns_observations', [])
    if not isinstance(passive_items, list) or len(passive_items) > 1000:
        raise ValueError('invalid passive observation list')
    if passive_items:
        lines = []
        for item in passive_items:
            if not isinstance(item, dict) or not isinstance(item.get('domain'), str) or not isinstance(item.get('replies'), dict):
                raise ValueError('invalid passive observation')
            if search and search.casefold() not in item['domain'].casefold():
                continue
            counts = item['replies']
            details = [label + ': ' + str(counts[label]) for label in ('A NXDOMAIN', 'AAAA NXDOMAIN', 'A SERVFAIL', 'AAAA SERVFAIL')
                       if isinstance(counts.get(label), int) and not isinstance(counts.get(label), bool) and 0 < counts[label] <= 5000]
            matched = item.get('matched_queries', {})
            if not isinstance(matched, dict):
                raise ValueError('invalid passive matches')
            matches = [label + ': ' + str(matched[label]) for label in ('A NXDOMAIN', 'AAAA NXDOMAIN', 'A SERVFAIL', 'AAAA SERVFAIL')
                       if isinstance(matched.get(label), int) and not isinstance(matched.get(label), bool)
                       and isinstance(counts.get(label), int) and not isinstance(counts.get(label), bool)
                       and 0 < matched[label] <= 5000 and matched[label] <= counts[label]]
            if matches:
                details.append('сопоставлено с запросом: ' + ', '.join(matches))
            lines.append(text(item['domain']) + ' — ' + text(', '.join(details) or 'нет подтверждённых данных'))
        passive_section = ('<section><h2>Пассивные DNS-ответы</h2><p>Это неподтверждённые наблюдения, '
                           'включая .ru, не предложения для VPN. NXDOMAIN и SERVFAIL могут быть нормальными; '
                           'часть ответов сопоставляется с видимым запросом, но подлинность не проверяется. '
                           'Отсутствие совпадения может означать, что запрос не был виден.</p><pre>' + '\n'.join(lines) + '</pre>' +
                           ('<p>Показана только часть имён.</p>' if queue.get('passive_dns_truncated') is True else '') + '</section>')
    inventory_section = ""
    if inventory_summary is not None:
        if inventory_summary is False:
            inventory_section = '<section><h2>Снимок маршрутизации</h2><p>Не удалось прочитать снимок.</p></section>'
        else:
            groups = inventory_summary['groups']
            inventory_section = ('<section><h2>Снимок DNS-маршрутов</h2><p>Время создания: ' +
                                 text(inventory_summary['created_at']) + '. Списков: ' + str(len(groups)) +
                                 ', записей .ru: ' + str(sum(g['ru_count'] for g in groups)) +
                                 '. Это ранее сохранённый снимок настроек, а не проверка фактического маршрута. '
                                 'Панель не изменяет роутер.</p></section>')
    if inventory_full is not None:
        if inventory_full is False:
            inventory_section = '<section><h2>Снимок маршрутизации</h2><p>Не удалось прочитать полный снимок.</p></section>'
        else:
            sections = []
            ru_flags = []
            for name, group in sorted(inventory_full['groups'].items()):
                flagged = sorted(entry for entry in group['entries'] if excluded_from_vpn(entry))
                if flagged and group['routes']:
                    ru_flags.append('<li>' + text(name) + ': ' + text(', '.join(flagged)) + '</li>')
                entries = sorted(group['entries'])
                excluded = sorted(group['excluded_entries'])
                if search and search.casefold() not in name.casefold():
                    entries = [entry for entry in entries if search.casefold() in entry.casefold()]
                    excluded = [entry for entry in excluded if search.casefold() in entry.casefold()]
                    if not entries and not excluded:
                        continue
                routes = ', '.join(', '.join('%s=%s' % (key, value) for key, value in route)
                                   for route in sorted(group['routes'])) or 'не указаны'
                sections.append('<details><summary>' + text(name) + ' — совпало записей: ' + str(len(entries)) +
                                ' из ' + str(len(group['entries'])) +
                                '</summary><p>DNS-маршруты: ' + text(routes) + '</p><p>Записи списка:</p><pre>' +
                                text('\n'.join(entries)) + '</pre><p>Длинный текст может быть сокращён; используйте поиск.</p><p>Исключения списка:</p><pre>' +
                                text('\n'.join(excluded)) + '</pre></details>')
            ru_warning = ('<p>Записи .ru найдены в списках, к которым привязаны DNS-маршруты. '
                          'Проверьте интерфейс и фактический путь отдельно:</p><ul>' + ''.join(ru_flags) + '</ul>') if ru_flags else ''
            audit = audit_groups(inventory_full['groups'])
            findings = audit['findings']
            audit_summary = ('<p>Текстовый обзор снимка: .ru — %d; общие платформы — %d; '
                             'повторы между списками — %d; пересечения родитель/поддомен — %d; '
                             'связанные исключения — %d. '
                             'Это только примеры для ручной проверки, фактические маршруты не определены.%s</p>' %
                             (len(findings['ru_entries']), len(findings['shared_platform_entries']),
                              len(findings['duplicates']), len(findings['parent_child']), len(findings['exclusion_interactions']),
                              ' Показана только часть находок.' if audit['truncated'] else ''))
            audit_rows = []
            for category, label in (('ru_entries', '.ru'), ('shared_platform_entries', 'Общие платформы'),
                                    ('duplicates', 'Повторы'), ('parent_child', 'Родитель и поддомен'),
                                    ('exclusion_interactions', 'Связанные исключения')):
                lines = []
                for item in findings[category]:
                    if category == 'parent_child':
                        line = (item['parent'] + ' → ' + item['child'] + '; списки: ' +
                                ', '.join(item['parent_groups']) + ' / ' + ', '.join(item['child_groups']))
                    elif category == 'exclusion_interactions':
                        line = ('список ' + item['group'] + ': включено ' + item['include'] +
                                '; исключено ' + item['exclude'])
                    else:
                        line = item['entry'] + '; списки: ' + ', '.join(item['groups'])
                        if category == 'shared_platform_entries':
                            line += ' — ' + ('вся платформа' if item['scope'] == 'whole_platform'
                                             else 'поддомен, возможны общие IP')
                    lines.append(line)
                if lines:
                    audit_rows.append('<details><summary>' + text(label) + ': ' + str(len(lines)) +
                                      '</summary><pre>' + text('\n'.join(lines)) + '</pre></details>')
            inventory_section = ('<section><h2>Сохранённые списки DNS-маршрутов</h2><p>Снимок от ' +
                                 text(inventory_full['created_at']) + '. Имена приватны; это не подтверждает '
                                 'фактический маршрут. Настройки не изменяются. Поиск также фильтрует '
                                 'сохранённые списки.</p>' + ru_warning + audit_summary + ''.join(audit_rows) +
                                 (''.join(sections) or '<p>Совпадений нет.</p>') + '</section>')
    overlap_section = ''
    dns_section = ''
    dns_answers_section = ''
    if dns_answers is False:
        dns_answers_section = '<section><h2>Сохранённые ответы DNS</h2><p>Не удалось прочитать результат.</p></section>'
    elif dns_answers is not None:
        entries = []
        for item in dns_answers['results']:
            if 'error' in item:
                value = 'ошибка: ' + item['error']
            else:
                result = item['result']
                value = ('код DNS: ' + str(result['rcode']) +
                         ('; ответ усечён' if result['truncated'] else '; адреса: ' + (', '.join(result['addresses']) or 'нет')))
            entries.append('<li>' + text(item['resolver']) + ': ' + text(value) + '</li>')
        dns_answers_section = ('<section><h2>Сохранённые ответы DNS</h2><p>' + text(dns_answers['domain']) +
                               ' (' + text(dns_answers.get('question_type', 'A')) + ')' +
                               ', время: ' + text(dns_answers['created_at']) +
                               '. Ответы из локального файла не проверены панелью. Разные адреса могут быть нормальными для CDN; '
                               'это не доказывает подмену или блокировку.</p><ul>' + ''.join(entries) + '</ul></section>')
    if dns_comparison is False:
        dns_section = '<section><h2>Сохранённое сравнение DNS</h2><p>Не удалось прочитать результат.</p></section>'
    elif dns_comparison is not None:
        observations = []
        from dns_compare import dns_advice
        advice = dns_advice(dns_comparison['results'])
        guidance = ''
        if advice:
            guidance = ('<p><strong>Сначала проверьте DNS.</strong> Через <code>' +
                        text(advice['nxdomain_interface']) + '</code> сервер вернул NXDOMAIN '
                        '(имя не найдено), а через <code>' + text(advice['address_interface']) +
                        '</code> тот же сервер вернул публичный адрес. Повторите проверку через защищённый DNS. '
                        'Если сайт с правильным адресом работает напрямую, достаточно исправить DNS для домена. '
                        'Добавлять его в VPN по этому признаку не нужно.</p>')
        series = dns_comparison.get('dns_series_state')
        if advice and all((item.get('tls_result') or {}).get('public_answer') is True
                          for row in dns_comparison.get('rounds', [dns_comparison]) for item in row['results']):
            guidance = guidance.replace('Повторите проверку через защищённый DNS.',
                                        'Защищённый DNS вернул публичный адрес по обоим путям.')
        if series == 'consistent_difference':
            guidance = '<p>Разница повторилась на одном подключении во всех трёх раундах.</p>' + guidance
        elif series:
            guidance = '<p>' + {
                'expired': 'Замеры устарели или часы расходятся. Повторите проверку DNS.',
                'unstable_difference': 'Разница в DNS непостоянна. Оставьте маршруты без изменений и проверьте позже.',
                'inconclusive': 'Серия не выявила устойчивого расхождения NXDOMAIN и публичного адреса.'
            }[series] + '</p>'
        for number, row in enumerate(dns_comparison.get('rounds', [dns_comparison]), 1):
            values = []
            for item in row['results']:
                if 'error' in item:
                    status = 'ошибка: ' + item['error']
                else:
                    result = item['result']
                    status = 'код DNS: ' + str(result['rcode'])
                    if result['truncated']:
                        status += '; ответ усечён'
                    elif result['rcode'] == 3:
                        status += ' · имя не найдено (NXDOMAIN)'
                    elif result['rcode'] == 2:
                        status += ' · ошибка сервера (SERVFAIL)'
                    elif result.get('public_answer') is True:
                        status += ' · получен публичный адрес'
                    elif result['rcode'] == 0 and result.get('public_answer') is False:
                        status += ' · публичного адреса этого типа нет'
                if 'tls_error' in item:
                    status += ' · защищённый DNS не проверен'
                elif 'tls_result' in item:
                    tls = item['tls_result']
                    if tls['public_answer']:
                        status += ' · защищённый DNS вернул публичный адрес'
                    elif tls['truncated']:
                        status += ' · ответ защищённого DNS усечён'
                    else:
                        status += ' · защищённый DNS без публичного адреса, код ' + str(tls['rcode'])
                values.append('<li>' + text(item['interface']) + ': ' + text(status) + '</li>')
            if series:
                observations.append('<h3>Раунд ' + str(number) + '</h3><p>' + text(row['created_at']) + '</p>')
            observations.append('<ul>' + ''.join(values) + '</ul>')
        dns_section = ('<section><h2>Сохранённое сравнение DNS</h2><p>' + text(dns_comparison['domain']) + ' (' +
                       text(dns_comparison['question_type']) + '), резолвер: ' + text(dns_comparison['resolver']) +
                       ', время: ' + text(dns_comparison['created_at']) +
                       '. Результат из локального файла, самостоятельно панель его не проверяла. '
                       'Данные ответа и фактический путь не подтверждены.</p>' + guidance + ''.join(observations) + '</section>')
    if overlap_review is not None:
        rows = []
        for overlap in overlap_review['overlaps']:
            rows.append('<li>' + text(overlap['group']) + ': родительские записи — ' +
                        text(', '.join(overlap['configured_parents']) or 'нет') + '; дочерние — ' +
                        text(', '.join(overlap['configured_children']) or 'нет') + '; связанные исключения — ' +
                        text(', '.join(overlap['related_exclusions']) or 'нет') +
                        '; возможный суффикс без точки — ' +
                        text(', '.join(overlap.get('possible_raw_suffix_collisions', [])) or 'нет') +
                        '; возможный суффикс исключений без точки — ' +
                        text(', '.join(overlap.get('possible_raw_suffix_exclusions', [])) or 'нет') + '</li>')
        overlap_section = ('<section><h2>Пересечения для ' + text(overlap_review['candidate']) +
                           '</h2><p>Сравнение имён в сохранённом снимке, а не проверка фактического маршрута '
                           'или безопасности правила.</p>' + ('<ul>' + ''.join(rows) + '</ul>' if rows else '<p>Совпадений в снимке нет.</p>') + '</section>')
    if recent_events is not None:
        if not isinstance(recent_events, list) or any(not isinstance(line, str) for line in recent_events):
            raise ValueError("invalid event list")
        # Lifecycle records contain a per-instance stop token. Keep the
        # original private log for control, but never expose such lines here.
        events = ['[служебная запись управления скрыта]' if 'control_token' in line else line
                  for line in recent_events[-30:]]
        if search:
            events = [line for line in events if search.casefold() in line.casefold()]
        events_section = ('<section><h2>Последние записи журнала</h2>'
                          '<p>Записи не подтверждают, что наблюдатель сейчас запущен. '
                          'Журнал может включать и .ru: он не является VPN-списком. '
                          'Поиск проверяет только последние 30 строк.</p><pre>' +
                          text("\n".join(events)) + '</pre></section>')
    return """<!doctype html>
<html lang="ru"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; form-action 'self'">
""" + refresh_meta + """
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Сканер — ручная проверка</title>
<style>body{font:16px system-ui,sans-serif;background:#101820;color:#edf2f6;margin:2rem;line-height:1.5}
main{max-width:1100px;margin:auto}h1{font-size:1.8rem}p{color:#c6d2dc}table{width:100%;border-collapse:collapse}
th,td{padding:.7rem;text-align:left;vertical-align:top;border-bottom:1px solid #354452;overflow-wrap:anywhere}
th{color:#9dc9ec} .wrap{overflow-x:auto} small{color:#a9bac7} pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#192530;padding:1rem} input,button{font:inherit;padding:.35rem}</style></head>
<body><main><h1>Случаи для ручной проверки</h1>
""" + ('<p><strong>Демонстрация: все данные вымышлены.</strong></p>' if queue.get('demo') is True else '') + """
<p>""" + source_description + """ Ошибки не доказывают блокировку; маршруты не менялись.</p>
<p>Пассивный наблюдатель видит только обычные DNS-запросы IPv4 по UDP. DoH, DoT, IPv6, DNS по TCP, кэш и подключения по IP могут остаться незамеченными; пустой отчёт не подтверждает отсутствие проблем.</p>
<p>Первая и последняя записи определяются порядком в журнале; часы устройства могли измениться.</p>
<p>Пассивное наблюдение не видит HTTP-статусы внутри HTTPS приложений: например, ошибка 403 в игре сама по себе в этот отчёт не попадёт. Отдельная активная проверка делает собственные запросы и может отличаться от запросов приложения.</p>
""" + refresh_note + """
""" + control_link + """
""" + selection_link + """
""" + search_form + """
<p>Показано доменов: <strong>""" + str(len(candidates)) + """</strong> из """ + str(total_candidates) + """. Отчёт содержит историю доменов — храните его приватно.</p>
""" + (('<p>Показаны только первые 1000 совпадений; ' +
        ('используйте поиск, чтобы уточнить список.' if live else 'уточните очередь или используйте поиск в панели.') +
        '</p>') if display_truncated else '') + """
""" + partial_note + """
""" + comparison_note + """
<p>Неразобранных результатов: <strong>""" + str(invalid_results) + """</strong>. Причиной может быть неполная запись.</p>
<p>Пропущенных результатов из-за ограничения числа доменов: <strong>""" + str(omitted_results) + """</strong>.</p>
<p>Неразобранных или пропущенных пассивных DNS-ответов: <strong>""" + str(invalid_passive) + """</strong>.</p>
<p>Неразобранных или пропущенных записей о доменах: <strong>""" + str(invalid_seen) + """</strong>.</p>
<div class="wrap"><table><thead><tr><th>Домен</th><th>Результаты</th><th>Сравнение</th><th>Последняя запись в журнале</th></tr></thead>
<tbody>""" + body + """</tbody></table></div>
<p><small>Сравнение, если есть, загружено из локального файла и независимо не проверено. Время в мс включает соединение и получение заголовков, но не DNS или скорость загрузки.</small></p>""" + managed_section + confirmation_section + connection_section + dns_answers_section + dns_section + overlap_section + inventory_section + passive_section + observed_section + events_section + """
</main></body></html>"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("queue", type=Path)
    parser.add_argument("--out", type=Path, required=True, help="new HTML file; will not overwrite")
    args = parser.parse_args()
    try:
        queue = json.loads(read_bounded_file(args.queue, MAX_QUEUE_BYTES).decode("utf-8-sig"))
        html = render(queue)
        write_private_new(args.out, html)
        print("Private offline report created.")
    except (OSError, ValueError, TypeError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()

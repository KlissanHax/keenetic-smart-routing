"""Export an offline, read-only summary of saved list audits."""
import argparse
from collections import Counter
from datetime import datetime, timezone
from html import escape
import json
from pathlib import Path

from confirmation import _time
from inventory_diff import load_snapshot, normalize, read_bounded_file
from rule_review import CoverageIndex
from maintenance_scan import MAX_REPORT_BYTES, _validate_saved_batch
from manual_apply import unique_fields
from private_file import write_private_new
from domain_policy import read_protected


def collect(snapshot, reports, now, *, expected_hash=None, expected_hashes=None):
    """Keep only derived rows in memory. Partial reports are allowed, duplicates are not."""
    import hashlib
    from dashboard import read_maintenance_report
    if not 1 <= len(reports) <= 32 or expected_hash is not None and len(reports) != 1:
        raise ValueError('expected one to 32 reports')
    if expected_hashes is not None and len(expected_hashes) != len(reports):
        raise ValueError('incomplete report fingerprints')
    inventory = load_snapshot(snapshot)
    batches = []
    seen = set()
    memberships = {}
    limited = set()
    pair = previous = None
    for index, path in enumerate(reports):
        raw = read_bounded_file(path, MAX_REPORT_BYTES, require_stable=True)
        if expected_hash is not None and hashlib.sha256(raw).hexdigest() != expected_hash:
            raise ValueError('report changed since preview')
        if expected_hashes is not None and hashlib.sha256(raw).hexdigest() != expected_hashes[index]:
            raise ValueError('report changed during queue processing')
        data = json.loads(raw.decode('utf-8-sig'), object_pairs_hook=unique_fields)
        batch = read_maintenance_report(path, now.isoformat(), data)
        group = batch['source_group']
        _, checked = _validate_saved_batch(inventory, group, data, now)
        if pair is not None and pair != checked['interfaces']:
            raise ValueError('different interfaces')
        pair = checked['interfaces']
        if previous is not None and (checked['created_at'] < previous or any(
                _time(sample['started_at']) < previous
                for items in checked['histories'].values() for sample in items)):
            raise ValueError('overlapping or reversed audit times')
        previous = checked['created_at']
        for name, state in batch['states'].items():
            if (group, name) in seen:
                raise ValueError('duplicate audit row')
            if name in limited and checked['errors'].get(name) == 'DeferredRateLimit' and not checked['histories'][name]:
                state = batch['states'][name] = 'rate_limited'
            if state == 'rate_limited':
                limited.add(name)
            seen.add((group, name))
            memberships.setdefault(name, {})[group] = state
        batch['stamp'] = previous.astimezone(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')
        batches.append(batch)
    conflicts = {name for name, rows in memberships.items() if len(set(rows.values())) > 1}
    for batch in batches:
        for name in conflicts.intersection(batch['states']):
            batch['states'][name] = 'conflict'
    return batches, memberships, conflicts, CoverageIndex(normalize(inventory))


def overview(batches, memberships, conflicts, protected=frozenset(), coverage=None):
    from dashboard import review_outcome
    per_batch = [Counter(review_outcome(batch['reason'], state, name, protected, coverage)
                         for name, state in batch['states'].items()) for batch in batches]
    counts = Counter()
    for outcomes in per_batch:
        counts.update(outcomes)
    rows = sum(counts.values())
    html = ('<h1>Сводка по выбранным отчётам</h1><p>Порций — ' + str(len(batches)) +
            '. Записей — ' + str(rows) + '. Разных доменов — ' + str(len(memberships)) +
            '.</p>')
    html += ('<p class="lead">Начните с ручной проверки. Убедитесь, что без VPN работает нужная функция сервиса.</p>'
             if counts['check'] else '<p class="lead">Сейчас нет записей для рассмотрения на исключение из VPN.</p>')
    html += '<nav class="outcomes" aria-label="Результаты по типам">'
    for key, title, explanation in (
            ('check', 'Проверить вручную', 'Ответили по обоим путям'),
            ('guarded', 'Сохранить маршрут', 'Защита или особый сервис'),
            ('overlap', 'Сверить пересечения', 'Есть связанные правила'),
            ('keep', 'Оставить в VPN', 'Первый путь работал хуже'),
            ('limited', 'Проверить позже', 'Сайт ограничил запросы'),
            ('unknown', 'Недостаточно данных', 'Вывод пока ненадёжен')):
        anchor = next((idx for idx, part in enumerate(per_batch, 1) if part[key]), None)
        html += (f'<a href="#part-{anchor}-{key}">' if anchor else '<div>')
        html += f'<strong>{title} — {counts[key]}</strong><small>{explanation}</small>'
        html += '</a>' if anchor else '</div>'
    html += '</nav><p class="hint">Карточка ведёт к первой подходящей группе. Повторные записи учитываются в каждом списке.</p>'
    html += '<nav aria-label="Перейти к части отчёта"><h2>По спискам</h2><ol>'
    for index, (batch, outcomes) in enumerate(zip(batches, per_batch), 1):
        html += (f'<li><a href="#batch-{index}">' + escape(batch['source_group']) +
                 '</a> · записей ' + str(len(batch['states'])) +
                 ' · проверить вручную ' + str(outcomes['check']) +
                 (' · сохранить маршрут ' + str(outcomes['guarded']) if outcomes['guarded'] else '') +
                 (' · сверить пересечения ' + str(outcomes['overlap']) if outcomes['overlap'] else '') +
                 (' · проверка не завершена' if batch['reason'] != 'completed' else '') + '</li>')
    html += '</ol></nav>'
    repeated = sorted(name for name, groups in memberships.items() if len(groups) > 1)
    if repeated:
        html += ('<details open><summary>Общие домены нескольких списков · ' + str(len(repeated)) +
                 '</summary><p>Удаление из одного списка может не изменить маршрут.</p><ul>')
        for name in repeated:
            html += ('<li><code>' + escape(name) + '</code> — ' +
                     ', '.join(map(escape, sorted(memberships[name]))) +
                     ('. Результаты расходятся. Повторите проверку.' if name in conflicts else '') + '</li>')
        html += '</ul></details>'
    return html


def render_report(snapshot, report, now, *, expected_hash=None, demo=False, queue_notice=None, expected_hashes=None, protected=frozenset()):
    from dashboard import maintenance_summary
    paths = report if isinstance(report, list) else [report]
    batches, memberships, conflicts, coverage = collect(snapshot, paths, now, expected_hash=expected_hash,
                                                        expected_hashes=expected_hashes)
    stamp = batches[-1]['stamp']
    page = """<!doctype html><html lang="ru"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Ревизия списка VPN</title><style>
body{background:#0e1821;color:#e5eff8;font:1rem/1.55 system-ui,sans-serif;margin:0}
main{width:min(56rem,90%);margin:2rem auto;overflow-wrap:anywhere}
h1,h2{line-height:1.2;text-wrap:balance}h1{font-size:clamp(1.65rem,4vw,2.4rem);margin-bottom:.5rem}
h1+p{text-wrap:balance}p{orphans:2;widows:2}
.outcomes{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:.6rem}
.outcomes>*{display:grid;align-content:start;padding:.9rem 1rem;border-radius:.75rem;background:#192d3c}
.outcomes a{border:1px solid #426c76;text-decoration:none}.outcomes a:hover{background:#244858}
.outcomes div{background:#142431;color:#a6bac9}.outcomes small,.hint{color:#bccedf;font-size:.88rem}
details:target,a:focus-visible{outline:2px solid #facc82;outline-offset:3px}
.lead{padding:.75rem 1rem;border-left:3px solid #8fe5d6;background:#16323a}
details,article{scroll-margin-top:1rem}li+li{margin-top:.45rem}hr{border:0;border-top:1px solid #305067;margin:2rem 0}
@media(max-width:820px){.outcomes{grid-template-columns:repeat(2,minmax(0,1fr))}}
@media(max-width:540px){.outcomes{grid-template-columns:1fr}main{margin:1rem auto}.outcomes>*{padding:.65rem .85rem}}
a{color:#8fe5d6}nav li{padding:.35rem 0}article:target{border-top:2px solid #8fe5d6}header{color:#8fe5d6;font-size:.88rem}h2{font-size:1.55rem}
details{background:#192d3c;margin:.8rem 0;padding:1rem;border-radius:.9rem}
summary{cursor:pointer;color:#a6e5dc}code{font-size:1rem}
footer{color:#bccedf;margin-top:1.6rem}summary:focus-visible{outline:2px solid currentColor}
</style></head><body><main id="top"><header>KEENETIC SMART ROUTING · """ + stamp + """</header>"""
    if demo:
        page += '<p><strong>Демонстрация. Все данные вымышлены.</strong></p>'
    if queue_notice:
        page += '<p><strong>' + escape(queue_notice) + '</strong></p>'
    if len(batches) > 1:
        page += overview(batches, memberships, conflicts, protected, coverage)
    for index, batch in enumerate(batches, 1):
        if len(batches) > 1:
            page += f'<article id="batch-{index}"><hr><p>Порция ' + str(index) + ' · ' + batch['stamp'] + '</p>'
        page += maintenance_summary(batch, coverage, protected, part_number=index)
        if len(batches) > 1:
            page += '<a href="#top">Вернуться к сводке</a></article>'
    page += ('<footer>Включены только переданные отчёты. Проверено по сохранённому снимку. '
             'Текущая доступность сайтов может измениться. Файл содержит имена доменов.</footer></main></body></html>')
    return page


def export(snapshot, report, output, now, *, queue_notice=None, expected_hashes=None, protected=frozenset()):
    write_private_new(output, render_report(snapshot, report, now, queue_notice=queue_notice,
                                            expected_hashes=expected_hashes, protected=protected), sync=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('snapshot', type=Path)
    parser.add_argument('report', type=Path, nargs='+')
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--protect-file', type=Path)
    args = parser.parse_args()
    try:
        export(args.snapshot, args.report, args.out, datetime.now(timezone.utc), protected=read_protected(args.protect_file))
    except FileExistsError:
        parser.error('Choose an unused output path.')
    except (ValueError, OSError, TypeError, KeyError, OverflowError, RecursionError):
        parser.error('Check snapshot, report, timestamps and output directory.')


if __name__ == '__main__':
    main()

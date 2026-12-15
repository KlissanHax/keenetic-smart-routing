"""Export an offline, read-only summary of saved list audits."""
import argparse
from collections import Counter
from datetime import datetime, timezone
from html import escape
import json
from pathlib import Path

from dashboard import maintenance_summary, read_maintenance_report
from confirmation import _time
from inventory_diff import load_snapshot, normalize, read_bounded_file
from rule_review import CoverageIndex
from maintenance_scan import MAX_REPORT_BYTES, _validate_saved_batch
from manual_apply import unique_fields
from private_file import write_private_new


def collect(snapshot, reports, now):
    """Keep only derived rows in memory. Partial reports are allowed, duplicates are not."""
    if not 1 <= len(reports) <= 32:
        raise ValueError('expected one to 32 reports')
    inventory = load_snapshot(snapshot)
    batches = []
    seen = set()
    memberships = {}
    pair = previous = None
    for path in reports:
        raw = read_bounded_file(path, MAX_REPORT_BYTES, require_stable=True)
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
            seen.add((group, name))
            memberships.setdefault(name, {})[group] = state
        batch['stamp'] = previous.astimezone(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')
        batches.append(batch)
    conflicts = {name for name, rows in memberships.items() if len(set(rows.values())) > 1}
    for batch in batches:
        for name in conflicts.intersection(batch['states']):
            batch['states'][name] = 'conflict'
    return batches, memberships, conflicts, CoverageIndex(normalize(inventory))


def overview(batches, memberships, conflicts):
    counts = Counter(state for batch in batches for state in batch['states'].values())
    rows = sum(counts.values())
    checks = counts['repeated_root_responses_review_manually']
    kept = counts['repeated_difference_review_manually']
    delayed = counts['rate_limited']
    html = ('<h1>Сводка по выбранным отчётам</h1><p>Порций — ' + str(len(batches)) +
            '. Записей — ' + str(rows) + '. Разных доменов — ' + str(len(memberships)) +
            '.</p><p>Проверить вручную — ' + str(checks) + '. Оставить в VPN — ' + str(kept) +
            '. Проверить позже — ' + str(delayed) + '. Недостаточно данных — ' +
            str(rows - checks - kept - delayed) + '.</p>')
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


def export(snapshot, report, output, now):
    paths = report if isinstance(report, list) else [report]
    batches, memberships, conflicts, coverage = collect(snapshot, paths, now)
    stamp = batches[-1]['stamp']
    page = """<!doctype html><html lang="ru"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Ревизия списка VPN</title><style>
body{background:#0e1821;color:#e5eff8;font:1rem/1.55 system-ui,sans-serif;margin:0}
main{width:min(46rem,90%);margin:3rem auto;overflow-wrap:anywhere}
header{color:#8fe5d6;font-size:.88rem}h2{font-size:1.55rem}
details{background:#192d3c;margin:.8rem 0;padding:1rem;border-radius:.9rem}
summary{cursor:pointer;color:#a6e5dc}code{font-size:1rem}
footer{color:#bccedf;margin-top:1.6rem}summary:focus-visible{outline:2px solid currentColor}
</style></head><body><main><header>KEENETIC SMART ROUTING · """ + stamp + """</header>"""
    if len(batches) > 1:
        page += overview(batches, memberships, conflicts)
    for index, batch in enumerate(batches, 1):
        if len(batches) > 1:
            page += '<hr><p>Порция ' + str(index) + ' · ' + batch['stamp'] + '</p>'
        page += maintenance_summary(batch, coverage)
    page += ('<footer>Включены только переданные отчёты. Проверено по сохранённому снимку. '
             'Текущая доступность сайтов может измениться. Файл содержит имена доменов.</footer></main></body></html>')
    write_private_new(output, page)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('snapshot', type=Path)
    parser.add_argument('report', type=Path, nargs='+')
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    try:
        export(args.snapshot, args.report, args.out, datetime.now(timezone.utc))
    except FileExistsError:
        parser.error('Choose an unused output path.')
    except (ValueError, OSError, TypeError, KeyError, OverflowError, RecursionError):
        parser.error('Check snapshot, report, timestamps and output directory.')


if __name__ == '__main__':
    main()

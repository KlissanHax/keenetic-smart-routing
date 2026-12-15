"""Export an offline, read-only summary of one saved list audit."""
import argparse
from datetime import datetime, timezone
import json
from pathlib import Path

from dashboard import maintenance_summary, read_maintenance_report
from inventory_diff import load_snapshot, read_bounded_file
from maintenance_scan import MAX_REPORT_BYTES, _validate_saved_batch
from manual_apply import unique_fields
from private_file import write_private_new


def export(snapshot, report, output, now):
    raw = read_bounded_file(report, MAX_REPORT_BYTES, require_stable=True)
    data = json.loads(raw.decode('utf-8-sig'), object_pairs_hook=unique_fields)
    batch = read_maintenance_report(report, now.isoformat(), data)
    _, checked = _validate_saved_batch(load_snapshot(snapshot), batch['source_group'], data, now)
    stamp = checked['created_at'].astimezone(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')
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
    page += maintenance_summary(batch)
    page += ('<footer>Осталось за пределами этой порции подходящих записей в группе — ' +
             str(batch['not_selected']) + '. Проверено по сохранённому снимку. '
             'Текущая доступность сайтов может измениться. Файл содержит имена доменов.</footer></main></body></html>')
    write_private_new(output, page)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('snapshot', type=Path)
    parser.add_argument('report', type=Path)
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

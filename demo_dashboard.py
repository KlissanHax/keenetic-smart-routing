"""Ten-minute localhost UI demo with synthetic reports and no observer."""
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import tempfile

from dashboard import Dashboard, serve_bounded
from inventory_diff import snapshot_fingerprint
from private_file import write_private_new


def demo_files(root, now):
    names = ['denied.example', 'limited.example', 'recovered.example']
    stamp = now.isoformat()
    groups = [
        {'name': 'demo-1', 'entries': names + ['direct.example.ru'], 'excluded_entries': [],
         'routes': [{'interface': 'DemoVPN'}]},
        {'name': 'demo-2', 'entries': ['media.example', 'updates.example', 'recovered.example'],
         'excluded_entries': ['local.media.example'], 'routes': [{'interface': 'DemoVPN'}]},
    ]
    snapshot = {'created_at': stamp, 'network_changes': False, 'groups': groups}
    rows = []
    for name, status in zip(names, (403, 429, 200)):
        items = []
        for minutes in (11, 6, 1):
            items.append({'domain': name, 'target_address': '1.1.1.1',
                          'started_at': (now - timedelta(minutes=minutes)).isoformat(),
                          'automatic_route_change': False, 'egress_distinct': True,
                          'observations': [{'interface': label, 'egress_stable': True,
                                            'attempts': [{'http_status': code}]}
                                           for label, code in [('DemoWAN', status), ('DemoVPN', 200)]]})
            if status == 429:
                break
        rows.append({'domain': name, 'comparisons': items, 'error_type': 'RateLimited' if status == 429 else None})
    report = {'source_group': 'demo-1', 'created_at': stamp, 'interfaces': ['DemoWAN', 'DemoVPN'],
              'snapshot_fingerprint': snapshot_fingerprint(snapshot), 'reason': 'completed', 'results': rows,
              'network_changes': False, 'automatically_approved': False, 'automatic_removal_allowed': False,
              'actual_route_verified': False, 'snapshot_freshness_verified': False,
              'eligible_total': len(rows), 'not_selected': 0, 'skipped_special_or_invalid': 1,
              'window_offset': 0, 'next_offset': None, 'spacing_seconds': 300}
    for path, data in [('inventory.json', snapshot), ('report.json', report)]:
        write_private_new(root / path, json.dumps(data))
    return root / 'inventory.json', root / 'report.json'


def main():
    queue = Path(__file__).parent / 'examples' / 'demo-queue.json'
    with tempfile.TemporaryDirectory() as work:
        inventory, report = demo_files(Path(work), datetime.now(timezone.utc))
        with Dashboard(queue, inventory_full_path=inventory, maintenance_report_path=report) as server:
            server.demo_mode = True
            print('Synthetic demo for 10 minutes. Ctrl+C to stop.')
            print('http://127.0.0.1:%d/maintenance' % server.server_port)
            print('Login: viewer')
            print('Session password: ' + server.password, flush=True)
            try:
                serve_bounded(server, 600)
            except KeyboardInterrupt:
                pass


if __name__ == '__main__':
    main()

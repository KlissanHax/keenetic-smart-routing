"""Ten-minute localhost UI demo with synthetic reports and no observer."""
from datetime import datetime, timedelta, timezone
import argparse
import json
from pathlib import Path
import tempfile

from dashboard import Dashboard, serve_bounded, read_maintenance_report, read_confirmation
from confirmation import evaluate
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
    target = [dict(row, domain='example.com') for row in rows[0]['comparisons']]
    control = [dict(row, domain='reference.example', target_address='8.8.8.8') for row in rows[2]['comparisons']]
    metadata = dict(context_label='demo', network_changes=False, automatically_approved=False, error_type=None)
    series = dict(metadata, comparisons=target, review=evaluate(target, 300, stamp, 3600),
                  control_series=dict(metadata, comparisons=control))
    write_private_new(root / 'paired.json', json.dumps(series))
    return root / 'inventory.json', root / 'report.json'


def check_session(inventory, root):
    """Preview both demo lists without arming a worker or accessing an interface."""
    from audit_session import AuditSession
    before = set(root.iterdir())
    args = (inventory, root, ['demo-1', 'demo-2'], 'DemoWAN', 'DemoVPN')
    plain = AuditSession(*args)
    session = AuditSession(*args, controls=('reference.example', 'demo'))
    preview = session.preview()
    return (preview['rows'] == 6 and preview['parts'] == 2 and preview['maximum_comparisons'] == 18
            and preview['session_digest'] != plain.digest and session.scope_id == plain.scope_id
            and preview['domain_checks'] == ['reference.example', 'demo']
            and preview['next_planned_local'] is None and preview['probes_started'] is False
            and not session.request('run', 0) and not session.request('site', 0, 'test.example')
            and session.thread is None and set(root.iterdir()) == before)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', action='store_true', help='check demo data without starting the local server')
    args = parser.parse_args()
    queue = Path(__file__).parent / 'examples' / 'demo-queue.json'
    with tempfile.TemporaryDirectory() as work:
        inventory, report = demo_files(Path(work), datetime.now(timezone.utc))
        paired = Path(work) / 'paired.json'
        if args.check:
            from demo_cases import CASES, example, render_cycle
            batch = read_maintenance_report(report, datetime.now(timezone.utc).isoformat())
            if (not check_session(inventory, Path(work))
                    or json.loads(queue.read_text(encoding='utf-8')).get('demo') is not True
                    or render_cycle().count('<summary>') != 4
                    or [key for key in CASES if example(key)[2]] != ['persistent']
                    or read_confirmation(paired).get('control_state') != 'http_policy_review'
                    or set(batch['states'].values()) != {'repeated_difference_review_manually',
                                                        'rate_limited', 'repeated_root_responses_review_manually'}):
                parser.error('demo data validation failed')
            print('Demo check OK. No server started.')
            return
        with Dashboard(queue, inventory_full_path=inventory, maintenance_report_path=report,
                       confirmation_path=paired) as server:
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

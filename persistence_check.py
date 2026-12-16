"""Read-only comparison of DNS inventory across two observations of the same router."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import secrets
import subprocess

from inventory_diff import dns_configuration_revision, load_snapshot, read_bounded_file
from keenetic_inventory import stable_inventory
from manual_apply import read_receipt, restore_plan, undo_plan, unique_fields
from private_file import write_private_new
from save_guard import compare


def _boot():
    raw = Path('/proc/sys/kernel/random/boot_id').read_bytes().strip()
    if not re.fullmatch(rb'[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}', raw):
        raise ValueError('boot identifier unavailable')
    return raw


def _tag(salt, purpose, value):
    return hashlib.sha256(bytes.fromhex(salt) + purpose + b'\0' + value).hexdigest()


def _operation(operation, snapshot, revision, salt):
    if operation is None:
        return None
    before_path, receipt_path, removal = operation
    before = load_snapshot(before_path)
    receipt = read_receipt(receipt_path, removal=removal)
    verify = restore_plan if removal else undo_plan
    plan = verify(before, snapshot, receipt, receipt['group'], receipt['interface'], receipt['domain'])
    if len(plan['routes']) != 1 or receipt['after'] != revision:
        raise ValueError('receipt does not match the entire DNS revision')
    return _tag(salt, b'receipt', json.dumps(receipt, sort_keys=True).encode())


def capture(*, salt=None, operation=None):
    salt = salt if salt is not None else secrets.token_hex(16)
    boot = _boot()
    current = stable_inventory(source='rc')
    revision = dns_configuration_revision(current)
    receipt_tag = _operation(operation, current, revision, salt)
    config = compare()
    if config not in ('match', 'different'):
        raise ValueError('comparison unavailable or unstable')
    if (revision != dns_configuration_revision(stable_inventory(source='sc'))
            or revision != dns_configuration_revision(stable_inventory(source='rc')) or boot != _boot()):
        raise ValueError('unstable or inconsistent DNS inventory')
    return dict(version=1, created_at=datetime.now(timezone.utc).isoformat(), salt=salt,
                boot_tag=_tag(salt, b'boot', boot), dns_tag=_tag(salt, b'dns', revision.encode()),
                configuration=config, receipt_tag=receipt_tag)


def read_marker(path):
    data = json.loads(read_bounded_file(path, 1024, require_stable=True).decode('ascii'),
                      object_pairs_hook=unique_fields)
    if (not isinstance(data, dict) or set(data) != {'version','created_at','salt','boot_tag','dns_tag',
                                                   'configuration','receipt_tag'}
            or type(data['version']) is not int or data['version'] != 1
            or not re.fullmatch('[a-f0-9]{32}', data['salt'])
            or data['configuration'] not in ('match','different')
            or any(not re.fullmatch('[a-f0-9]{64}', data[key]) for key in ('boot_tag','dns_tag'))
            or data['receipt_tag'] is not None and not re.fullmatch('[a-f0-9]{64}', data['receipt_tag'])
            or datetime.fromisoformat(data['created_at']).tzinfo != timezone.utc):
        raise ValueError('invalid private marker')
    return data


def check(marker, *, operation=None):
    before = read_marker(marker)
    if (operation is None) != (before['receipt_tag'] is None):
        raise ValueError('supply the same receipt and backup')
    after = capture(salt=before['salt'], operation=operation)
    if (datetime.fromisoformat(after['created_at']) < datetime.fromisoformat(before['created_at'])
            or before['receipt_tag'] != after['receipt_tag'] or read_marker(marker) != before):
        raise ValueError('observation cannot be compared')
    return compare_markers(before, after)


def compare_markers(before, after):
    if before['salt'] != after['salt'] or before['receipt_tag'] != after['receipt_tag']:
        raise ValueError('different observations')
    reboot = before['boot_tag'] != after['boot_tag']
    same = before['dns_tag'] == after['dns_tag']
    if not same:
        verdict = 'dns_changed'
    elif after['configuration'] != 'match':
        verdict = 'pending_changes'
    elif not reboot:
        verdict = 'same_boot'
    elif before['configuration'] != 'match':
        verdict = 'baseline_differed'
    else:
        verdict = 'dns_match_after_boot_change'
    return dict(result=verdict, boot_changed=reboot, dns_lists_and_routes_match=same,
                first_observation=before['created_at'], last_observation=after['created_at'],
                before_configuration=before['configuration'], current_configuration=after['configuration'],
                receipt_checked=before['receipt_tag'] is not None, actual_route_verified=False, network_changes=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--record', type=Path, help='new private marker before a future reboot')
    mode.add_argument('--check', type=Path, help='prior marker from the same device')
    receipt = parser.add_mutually_exclusive_group()
    receipt.add_argument('--addition', type=Path, nargs=2, metavar=('BACKUP', 'RESULT'))
    receipt.add_argument('--removal', type=Path, nargs=2, metavar=('BACKUP', 'RESULT'))
    args = parser.parse_args()
    pair = args.addition or args.removal
    operation = (*pair, args.removal is not None) if pair else None
    try:
        if args.record:
            data = capture(operation=operation)
            write_private_new(args.record, json.dumps(data) + '\n', sync=True)
            result = dict(result='recorded', current_configuration=data['configuration'],
                          receipt_checked=operation is not None, network_changes=False, actual_route_verified=False)
        else:
            result = check(args.check, operation=operation)
    except (ValueError, TypeError, OSError, KeyError, OverflowError, RecursionError, subprocess.SubprocessError):
        parser.error('cannot verify marker, receipt, router state or time; no configuration command sent')
    print(json.dumps(result, indent=2))
    return 0 if result['result'] in ('recorded', 'dns_match_after_boot_change') else 1


if __name__ == '__main__':
    raise SystemExit(main())

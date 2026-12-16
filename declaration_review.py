"""Prepare the next local managed-list declaration from a verified single-change receipt."""
import argparse
import json
from pathlib import Path

from inventory_diff import MAX_BYTES, normalize, read_bounded_file
from managed_group_guard import inspect, inspect_candidate, REVIEW_LIMITATIONS
from manual_apply import restore_plan, read_receipt, undo_plan, unique_fields
from private_file import write_private_new
from verify_import import snapshot_source, timestamps_ordered


def reconcile(manifest, prior, backup, receipt, current, saved, *, removal=False):
    if (snapshot_source(current) != 'rc' or snapshot_source(saved) != 'sc'
            or not timestamps_ordered(backup, current) or not timestamps_ordered(backup, saved)
            or normalize(current) != normalize(saved)):
        raise ValueError('incompatible running and saved snapshots')
    group, interface, name = receipt['group'], receipt['interface'], receipt['domain']
    inspection = (inspect(manifest, prior, backup) if removal else
                  inspect_candidate(manifest, prior, backup, name))
    if (manifest['group'] != group or manifest['interface'] != interface
            or set(inspection['blockers']) - REVIEW_LIMITATIONS):
        raise ValueError('incompatible declaration or candidate')
    if removal:
        plan = restore_plan(backup, current, receipt, group, interface, name)
        if plan['other_dns_edits'] or name not in manifest['entries']:
            raise ValueError('not an isolated declared removal')
        entries = [item for item in manifest['entries'] if item != name]
    else:
        undo_plan(backup, current, receipt, group, interface, name)
        entries = [*manifest['entries'], name]
    updated = dict(manifest, entries=sorted(entries))
    if set(updated['entries']) != normalize(current)[group]['entries']:
        raise ValueError('declaration does not match the resulting group')
    return updated


def read_object(path, limit=MAX_BYTES):
    raw = read_bounded_file(path, limit, require_stable=True)
    return json.loads(raw.decode('utf-8-sig'), object_pairs_hook=unique_fields)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ('manifest', 'prior', 'backup', 'result', 'current', 'saved'):
        parser.add_argument('--' + key, required=True, type=Path)
    parser.add_argument('--removal', action='store_true', help='verify one removal instead of an addition')
    parser.add_argument('--out', type=Path, help='optional new declaration file. Never overwrite the original.')
    args = parser.parse_args()
    try:
        receipt = read_receipt(args.result, removal=args.removal)
        updated = reconcile(read_object(args.manifest, 65536), read_object(args.prior), read_object(args.backup),
                            receipt, read_object(args.current), read_object(args.saved), removal=args.removal)
        text = json.dumps(updated, ensure_ascii=True, separators=(',', ':')) + '\n'
        if len(text) > 65536:
            raise ValueError('declaration exceeds reader limit')
        if args.out:
            write_private_new(args.out, text, sync=True)
            if read_object(args.out, 65536) != updated:
                raise ValueError('output did not round-trip')
        print(json.dumps(dict(group=updated['group'], interface=updated['interface'], **{'removed' if args.removal else 'added': receipt['domain']},
                              entry_count=len(updated['entries']), new_declaration_saved=args.out is not None,
                              device_identity_verified=False, actual_route_verified=False, network_changes=False,
                              automatically_approved=False)))
    except (OSError, ValueError, TypeError, KeyError, OverflowError, RecursionError) as exc:
        parser.exit(1, 'Declaration review failed: ' + type(exc).__name__ + '. Verify inputs and any new output.\n')


if __name__ == '__main__':
    main()

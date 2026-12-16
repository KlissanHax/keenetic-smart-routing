"""Exercise the actual addition and undo logic against isolated copies of a DNS snapshot."""
from contextlib import nullcontext
from copy import deepcopy
from pathlib import Path
import tempfile

from inventory_diff import dns_configuration_revision, load_snapshot, normalize
from manual_apply import apply, check_proposal, read_receipt, restore, run_with_result_file, undo


def rehearse(snapshot, data):
    plan = check_proposal(snapshot, data)
    group, interface, domain = plan['group'], plan['interface'], plan['domain']
    original = normalize(snapshot)
    running = deepcopy(snapshot)
    saved = deepcopy(snapshot)
    target = next(item for item in running['groups'] if item['name'] == group)
    actions = []

    def read(*, source):
        if source not in ('rc', 'sc'):
            raise ValueError('unsupported source')
        return deepcopy(running if source == 'rc' else saved)

    def simulate(change):
        nonlocal saved
        if change == 'object-group fqdn ' + group + ' include ' + domain and actions in (
                [], ['include', 'save', 'remove', 'save']):
            target['entries'].append(domain)
            actions.append('include')
        elif change == 'object-group fqdn ' + group + ' no include ' + domain and actions in (
                ['include', 'save'], ['include', 'save', 'remove', 'save', 'include', 'save']):
            target['entries'].remove(domain)
            actions.append('remove')
        elif change == 'system configuration save' and actions and actions[-1] in ('include', 'remove'):
            saved = deepcopy(running)
            actions.append('save')
        else:
            raise ValueError('unexpected simulated command')
        return True

    with tempfile.TemporaryDirectory(prefix='dns-rehearsal-') as work:
        root = Path(work)
        before, receipt = root / 'before.json', root / 'result.json'
        result, recorded = run_with_result_file(receipt, lambda: apply(
            group, interface, domain, plan['dns_configuration_revision'], before,
            read=read, command=simulate, lock=nullcontext))
        if not recorded or not result['saved_state_verified']:
            raise ValueError('addition rehearsal failed')
        added = dns_configuration_revision(running)
        updated = normalize(running)
        expected = deepcopy(original)
        expected[group]['entries'].add(domain)
        if updated != expected or normalize(saved) != expected:
            raise ValueError('unexpected simulated addition')
        after = root / 'after.json'
        removal = root / 'removal.json'
        restored, recorded = run_with_result_file(removal, lambda: undo(
            load_snapshot(before), read_receipt(receipt), group, interface, domain, added, after,
            read=read, command=simulate, lock=nullcontext))
        if (not recorded or not restored['saved_state_verified'] or normalize(load_snapshot(after)) != expected
                or normalize(running) != original or normalize(saved) != original
                or actions != ['include', 'save', 'remove', 'save']):
            raise ValueError('undo rehearsal failed')
        readded, new_receipt = root / 'before-restore.json', root / 'restored.json'
        returned, recorded = run_with_result_file(new_receipt, lambda: restore(
            load_snapshot(after), read_receipt(removal, removal=True), group, interface, domain,
            dns_configuration_revision(running), readded, read=read, command=simulate, lock=nullcontext))
        if (not recorded or not returned['saved_state_verified'] or normalize(running) != expected
                or normalize(saved) != expected or normalize(load_snapshot(readded)) != original):
            raise ValueError('restore rehearsal failed')
        final = undo(load_snapshot(readded), read_receipt(new_receipt), group, interface, domain,
                     dns_configuration_revision(running), root / 'final.json',
                     read=read, command=simulate, lock=nullcontext)
        if (not final['saved_state_verified'] or normalize(running) != original or normalize(saved) != original
                or actions != ['include', 'save', 'remove', 'save'] * 2):
            raise ValueError('reversal of restore failed')
    return {'group': group, 'domain': domain, 'interface': interface,
            'before_rows': plan['rows_used'], 'added_rows': plan['rows_used'] + 1,
            'restored_rows': plan['rows_used'], 'simulated': True, 'network_changes': False,
            'return_verified_on_copy': True, 'actual_route_verified': False, 'automatically_approved': False}

"""Run an isolated, single-use browser confirmation for an offline rehearsal."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import time

from inventory_diff import load_snapshot, read_bounded_file
from manual_apply import check_proposal, unique_fields
from rehearsal import rehearse


def ask(plan, *, clock=time.monotonic):
    view = {key: plan[key] for key in ('domain', 'group', 'interface', 'rows_used')}
    view['simulation'] = True
    return prompt(view, clock=clock)


def panel_options(uid, gid):
    """Set credentials before the isolated Python interpreter starts."""
    from trial_preflight import id_conflicts
    status = id_conflicts(uid, gid)
    if (status['process_check_complete'] is not True or status['account_check_complete'] is not True
            or any(status[key] is not False for key in ('uid_active', 'gid_active', 'uid_in_account_files',
                                                         'gid_in_group_files', 'gid_in_passwd_primary'))):
        raise ValueError('unavailable or unverified panel identity')
    return dict(user=uid, group=gid, extra_groups=(), umask=0o077, cwd='/', env={'LC_ALL': 'C'})


def require_operator(identity):
    if os.name != 'posix' or not sys.stderr.isatty():
        raise ValueError('active panel requires an interactive POSIX terminal')
    if identity is not None:
        if os.getuid() != 0 or os.geteuid() != 0:
            raise ValueError('a separate identity requires a privileged operator')
    elif os.geteuid() == 0 or os.getuid() == 0 or os.getegid() == 0 or 0 in os.getgroups():
        raise ValueError('a privileged operator must specify a separate panel identity')


def ask_batch(plan, first, second, seconds, *, identity=None):
    require_operator(identity)
    return prompt(dict(kind='batch', group=plan['group'], selected=plan['selected'],
                       first=first, second=second, seconds=seconds), identity=identity)


def ask_domain(domain, control, first, second, *, identity=None):
    require_operator(identity)
    return prompt(dict(kind='domain', domain=domain, control=control, first=first, second=second),
                  identity=identity)


def prompt(view, *, clock=time.monotonic, identity=None):
    payload = json.dumps(view, ensure_ascii=True).encode('ascii')
    if len(payload) > 16384:
        raise ValueError('oversized panel request')
    command = [sys.executable, '-I', '-B', '-X', 'utf8',
               str(Path(__file__).resolve().with_name('approval_view.py'))]
    options = {}
    if identity is not None:
        options = panel_options(*identity)
        # The child has no access to the private project directory. Only fixed
        # program source goes on the command line. The selected batch uses stdin.
        source = read_bounded_file(Path(command[-1]), 32768, require_stable=True).decode('utf-8-sig')
        command[-1:] = ['-S', '-c', source]
    deadline = clock() + 120
    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          close_fds=True, **options) as child:
        try:
            output, _ = child.communicate(payload, timeout=max(0, deadline - clock()))
        except subprocess.TimeoutExpired:
            child.kill()
            child.communicate()
            return 'expired'
        except BaseException:
            child.kill()
            raise
        if clock() >= deadline:
            return 'expired'
        if child.returncode == 0:
            for choice in ('confirm', 'cancel', 'expired'):
                if output in ((choice + '\n').encode(), (choice + '\r\n').encode()):
                    return choice
        raise ValueError('invalid panel response')


def review(snapshot, data):
    plan = check_proposal(snapshot, data)
    decision = ask(plan)
    if decision == 'confirm':
        return dict(rehearse(snapshot, data), decision=decision)
    return {'decision': decision, 'network_changes': False, 'simulated': False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--snapshot', type=Path, required=True)
    parser.add_argument('--proposal', type=Path, required=True)
    args = parser.parse_args()
    try:
        raw = read_bounded_file(args.proposal, 4096, require_stable=True)
        data = json.loads(raw.decode('utf-8-sig'), object_pairs_hook=unique_fields)
        result = review(load_snapshot(args.snapshot), data)
    except (ValueError, TypeError, OSError, RecursionError, subprocess.SubprocessError):
        parser.exit(2, 'Check the snapshot, proposal and panel. Router settings unchanged.\n')
    print(json.dumps(result, ensure_ascii=True))
    return 0 if result['simulated'] else 1


if __name__ == '__main__':
    sys.exit(main())

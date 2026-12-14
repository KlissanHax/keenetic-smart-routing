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


def ask_batch(plan, first, second, seconds):
    if (os.name != 'posix' or os.geteuid() == 0 or os.getuid() == 0 or os.getegid() == 0
            or 0 in os.getgroups() or not sys.stderr.isatty()):
        raise ValueError('batch panel requires a non-root account and an interactive terminal')
    return prompt(dict(kind='batch', group=plan['group'], selected=plan['selected'],
                       first=first, second=second, seconds=seconds))


def prompt(view, *, clock=time.monotonic):
    payload = json.dumps(view, ensure_ascii=True).encode('ascii')
    if len(payload) > 16384:
        raise ValueError('oversized panel request')
    command = [sys.executable, '-I', '-B', '-X', 'utf8',
               str(Path(__file__).resolve().with_name('approval_view.py'))]
    deadline = clock() + 120
    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          close_fds=True) as child:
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

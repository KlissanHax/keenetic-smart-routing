"""Read-only hints before a temporary isolated trial; never starts services."""
import argparse
import json
import os
from pathlib import Path

MAX_ACCOUNT_CHARS = 1024 * 1024

def id_conflicts(uid, gid, proc=Path('/proc'), passwd_paths=(Path('/etc/passwd'), Path('/opt/etc/passwd')),
                 group_paths=(Path('/etc/group'), Path('/opt/etc/group'))):
    if (not isinstance(uid, int) or isinstance(uid, bool) or not isinstance(gid, int) or isinstance(gid, bool)
            or not 1 <= uid <= 2147483647 or not 1 <= gid <= 2147483647 or uid == 65534 or gid == 65534):
        raise ValueError('explicit non-root IDs other than nobody are required')
    active_uid = False
    active_gid = False
    process_check_complete = True
    try:
        entries = list(proc.iterdir())
    except OSError:
        entries, process_check_complete = [], False
    for entry in entries:
        if not entry.name.isdigit():
            continue
        try:
            with (entry / 'status').open(encoding='ascii', errors='strict') as source:
                lines = source.read(65537)
            if len(lines) > 65536:
                process_check_complete = False
                continue
            uid_lines = [line for line in lines.splitlines() if line.startswith('Uid:')]
            values = uid_lines[0].split()[1:] if len(uid_lines) == 1 else []
            if len(values) != 4 or any(not value.isdigit() for value in values):
                process_check_complete = False
            elif uid in [int(value) for value in values]:
                active_uid = True
            gid_lines = [line for line in lines.splitlines() if line.startswith('Gid:')]
            gids = gid_lines[0].split()[1:] if len(gid_lines) == 1 else []
            supplementary = [line for line in lines.splitlines() if line.startswith('Groups:')]
            groups = supplementary[0].split()[1:] if len(supplementary) == 1 else None
            if len(gids) != 4 or groups is None or any(not value.isdigit() for value in gids + groups):
                process_check_complete = False
            elif gid in [int(value) for value in gids + groups]:
                active_gid = True
        except FileNotFoundError:
            continue  # process exited during the scan
        except (OSError, UnicodeError):
            process_check_complete = False
    configured_uid = False
    primary_gid_in_passwd = False
    passwd_check_complete = True
    passwd_found = False
    for path in passwd_paths:
        try:
            with path.open(encoding='utf-8', errors='strict') as source:
                passwd_found = True
                data = source.read(MAX_ACCOUNT_CHARS + 1)
                if len(data) > MAX_ACCOUNT_CHARS:
                    passwd_check_complete = False
                    continue
                for line in data.splitlines():
                    if not line.strip() or line.lstrip().startswith('#'):
                        continue
                    fields = line.rstrip('\n').split(':')
                    if len(fields) < 7 or not fields[2].isdigit() or not fields[3].isdigit():
                        passwd_check_complete = False
                        continue
                    if int(fields[2]) == uid:
                        configured_uid = True
                    if int(fields[3]) == gid:
                        primary_gid_in_passwd = True
        except FileNotFoundError:
            continue
        except (OSError, UnicodeError):
            passwd_check_complete = False
    configured_gid = False
    group_found = False
    for path in group_paths:
        try:
            with path.open(encoding='utf-8', errors='strict') as source:
                group_found = True
                data = source.read(MAX_ACCOUNT_CHARS + 1)
                if len(data) > MAX_ACCOUNT_CHARS:
                    passwd_check_complete = False
                    continue
                for line in data.splitlines():
                    if not line.strip() or line.lstrip().startswith('#'):
                        continue
                    fields = line.rstrip('\n').split(':')
                    if len(fields) < 4 or not fields[2].isdigit():
                        passwd_check_complete = False
                        continue
                    if int(fields[2]) == gid:
                        configured_gid = True
        except FileNotFoundError:
            continue
        except (OSError, UnicodeError):
            passwd_check_complete = False
    return {'uid_active': active_uid, 'gid_active': active_gid, 'process_check_complete': process_check_complete,
            'uid_in_account_files': configured_uid, 'account_check_complete': passwd_check_complete and passwd_found and group_found,
            'gid_in_group_files': configured_gid, 'gid_in_passwd_primary': primary_gid_in_passwd,
            'scope': 'snapshot only; another process may start later and other account databases may exist'}


def inspect(uid, gid):
    result = id_conflicts(uid, gid)
    try:
        space = os.statvfs('/tmp')
        free_bytes = space.f_bavail * space.f_frsize
    except (AttributeError, OSError):
        free_bytes = None
    return {'id_checks': result, 'temporary_free_bytes': free_bytes,
            'root_now': (os.geteuid() == 0) if hasattr(os, 'geteuid') else None,
            'changes_made': False, 'ready_to_start': False,
            'note': ('Read-only hints, not a reservation or guarantee of isolation, free memory, '
                     'network safety, test readiness or recovery. No service is started.')}


def binding_check(first, second, *, binding_socket=None):
    """Test this process's binding permissions without connecting to any host."""
    import re
    import socket
    from interface_compare import verify_binding, BindingUnverified, primary_ipv4
    from binding_helper import request_bound_socket
    if first == second or any(not re.fullmatch(r'[A-Za-z0-9_.-]{1,15}', name) for name in (first, second)):
        raise ValueError('two different valid interface names required')
    states = []
    addresses = []
    for name in (first, second):
        state = 'unsupported'
        address = None
        if hasattr(socket, 'SO_BINDTODEVICE') and hasattr(socket, 'if_nametoindex'):
            try:
                socket.if_nametoindex(name)
                factory = (socket.socket(socket.AF_INET, socket.SOCK_STREAM) if binding_socket is None
                           else request_bound_socket(binding_socket, name))
                with factory as raw:
                    if binding_socket is None:
                        raw.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, name.encode('ascii') + b'\0')
                    verify_binding(raw, name)
                    state = 'verified'
                    try:
                        address = primary_ipv4(raw, name)
                    except (OSError, ImportError, ValueError):
                        pass
            except BindingUnverified:
                state = 'unverified'
            except PermissionError:
                state = 'permission_denied'
            except OSError:
                state = 'unavailable'
        states.append(state)
        addresses.append(address)
    available = [value not in (None, '0.0.0.0') for value in addresses]
    return {'binding_in_order': states, 'both_bindings_verified': states == ['verified', 'verified'],
            'primary_ipv4_available': available, 'ready_for_comparison': all(available),
            'network_changes': False, 'connections_started': False, 'actual_route_verified': False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--uid', type=int)
    parser.add_argument('--gid', type=int)
    parser.add_argument('--interfaces', nargs=2, metavar=('FIRST', 'SECOND'),
                        help='check socket binding as the current account without sending traffic')
    parser.add_argument('--binding-socket', type=Path, help='optional local socket for the bounded Linux binding trial')
    args = parser.parse_args()
    try:
        if args.interfaces:
            if args.uid is not None or args.gid is not None:
                parser.error('binding check uses only the current account')
            report = binding_check(*args.interfaces, binding_socket=args.binding_socket)
            print(json.dumps(report, indent=2))
            return 0 if report['ready_for_comparison'] else 2
        if args.uid is None or args.gid is None or args.binding_socket is not None:
            parser.error('use --uid and --gid, or --interfaces')
        print(json.dumps(inspect(args.uid, args.gid), ensure_ascii=False, indent=2))
    except ValueError as exc:
        parser.exit(1, 'Preflight failed: %s\n' % exc)


if __name__ == '__main__':
    raise SystemExit(main())

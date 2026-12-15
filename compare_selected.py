"""Run bounded, explicitly selected comparisons; never modifies router settings."""
import argparse
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import stat
import subprocess

from export_selection import make_selection
from interface_compare import bounded_measure as measure
from inventory_diff import read_bounded_file
from private_file import write_private_new

MAX_SELECTED = 3
MAX_QUEUE_BYTES = 5 * 1024 * 1024


def private_directory(path):
    directory = Path(path)
    info = directory.lstat()
    if not stat.S_ISDIR(info.st_mode) or directory.is_symlink():
        raise ValueError("output must be an existing non-symlink directory")
    if os.name == "posix" and (info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) & 0o077):
        raise ValueError("output directory must be owned by this user and private (0700)")
    return directory


def selected_targets(queue, domains, directory):
    if not 1 <= len(domains) <= MAX_SELECTED:
        raise ValueError("select one to three domains")
    selected = make_selection(queue, domains)
    root = private_directory(directory)
    paths = [(name, root / ("comparison-" + hashlib.sha256(name.encode("ascii")).hexdigest()[:16] + ".json"))
             for name in selected]
    if len({path for _, path in paths}) != len(paths):
        raise ValueError("output filename collision")
    if any(os.path.lexists(path) for _, path in paths):
        raise FileExistsError("comparison output already exists; choose an empty private directory")
    return paths


def validate_interfaces(first, second):
    if not hasattr(socket, "SO_BINDTODEVICE"):
        raise ValueError("interface binding is unavailable")
    if first == second:
        raise ValueError("interfaces must differ")
    for interface in (first, second):
        if not isinstance(interface, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", interface):
            raise ValueError("invalid interface name")
        socket.if_nametoindex(interface)


def run_selected(queue, domains, first, second, directory, target_address=None):
    paths = selected_targets(queue, domains, directory)
    if target_address is not None:
        candidate = ipaddress.ip_address(target_address)
        if len(paths) != 1 or candidate.version != 4 or not candidate.is_global or candidate.is_multicast:
            raise ValueError('explicit address requires one domain and a public IPv4')
        target_address = str(candidate)
    dir_fd = None
    try:
        if os.name == 'posix':
            if os.open not in os.supports_dir_fd or not hasattr(os, 'O_DIRECTORY') or not hasattr(os, 'O_NOFOLLOW'):
                raise ValueError('secure output directory access is unavailable')
            dir_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            info = os.fstat(dir_fd)
            if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) & 0o077:
                raise ValueError('output directory must be owned and private')
            for _, output in paths:
                try:
                    os.stat(output.name, dir_fd=dir_fd, follow_symlinks=False)
                except FileNotFoundError:
                    continue
                raise FileExistsError('comparison output already exists')
        validate_interfaces(first, second)
        for domain, output in paths:
            started_at = datetime.now(timezone.utc).isoformat()
            try:
                result = (measure(domain, first, second, target_address=target_address) if target_address is not None
                          else measure(domain, first, second))
            except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
                result = {"domain": domain, "started_at": started_at, "observations": [], "egress_distinct": None,
                          "review_hint": "insufficient_evidence", "automatic_route_change": False,
                          "dns_route": "target_address_explicit" if target_address is not None else "system_default_unverified",
                          "target_address": target_address, "error": type(exc).__name__}
            content = json.dumps(result, ensure_ascii=False, indent=2) + "\n"
            if dir_fd is None:
                write_private_new(output, content)
            else:
                write_private_new(output.name, content, dir_fd=dir_fd)
    finally:
        if dir_fd is not None:
            os.close(dir_fd)
    return len(paths)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("queue", type=Path)
    parser.add_argument("first_interface")
    parser.add_argument("second_interface")
    parser.add_argument("domains", nargs="+")
    parser.add_argument("--out-dir", required=True, type=Path)
    parser.add_argument("--address", help="explicit public IPv4, only for one selected domain")
    args = parser.parse_args()
    try:
        data = read_bounded_file(args.queue, MAX_QUEUE_BYTES)
        queue = json.loads(data.decode("utf-8-sig"))
        count = run_selected(queue, args.domains, args.first_interface, args.second_interface, args.out_dir,
                             target_address=args.address)
        print("Saved %d local comparison files; no routing rules changed." % count)
    except (OSError, ValueError, TypeError, UnicodeError) as exc:
        parser.exit(1, "Comparison stopped: " + type(exc).__name__ + "\n")


if __name__ == "__main__":
    main()

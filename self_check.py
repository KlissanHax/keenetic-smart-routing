"""Read-only environment hints; never opens capture sockets or changes settings."""
import json
import os
import platform
import shutil
import socket
import sys

try:
    import ssl
except ImportError:
    ssl = None


def inspect():
    linux = sys.platform.startswith('linux')
    get_euid = getattr(os, 'geteuid', None)
    return {
        'python': '%d.%d.%d' % sys.version_info[:3],
        'python_supported': sys.version_info >= (3, 9),
        'platform': sys.platform,
        'architecture': platform.machine() or 'unknown',
        'linux': linux,
        'running_as_root': (get_euid() == 0) if get_euid else None,
        'af_packet_exposed': hasattr(socket, 'AF_PACKET'),
        'bind_to_device_exposed': hasattr(socket, 'SO_BINDTODEVICE'),
        'ndmc_found': bool(shutil.which('ndmc') or os.path.isfile('/bin/ndmc')) if linux else False,
        'tls_support': bool(getattr(ssl, 'OPENSSL_VERSION', None)),
        'proc_identity_readable': os.access('/proc/self/stat', os.R_OK) if linux else False,
        'capture_test': 'not attempted',
        'route_and_dns_changes': False,
        'ready_to_install': False,
        'note': ('Environment hints only: permissions, dependencies, isolation, router compatibility, '
                 'recovery and actual network paths are not verified; no installation performed.'),
    }


def main():
    print(json.dumps(inspect(), ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()

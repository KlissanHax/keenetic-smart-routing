"""Short-lived Linux helper that hands pre-bound IPv4 TCP sockets to one local user."""
import argparse
from array import array
import os
from pathlib import Path
import re
import signal
import socket
import struct
import tempfile
import time


PEER = struct.Struct('=iii')
MAX_REQUEST = 16
PROTOCOL = b'ksr1:'


def peer_uid(connection):
    return PEER.unpack(connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, PEER.size))[1]


def send_bound_socket(connection, uid, allowed):
    """Only create a socket and bind it. The caller chooses and opens the destination."""
    if peer_uid(connection) != uid:
        return False
    connection.settimeout(1)
    request = connection.recv(len(PROTOCOL) + MAX_REQUEST + 1)
    if not request.startswith(PROTOCOL):
        return False
    name = request[len(PROTOCOL):]
    if name not in allowed:
        return False
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as bound:
        bound.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, name + b'\0')
        connection.sendmsg([b'+'], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array('i', [bound.fileno()]))])
    return True


def request_bound_socket(path, name):
    if not re.fullmatch(r'[A-Za-z0-9_.-]{1,15}', name):
        raise ValueError('invalid interface name')
    descriptors = []
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as connection:
            connection.settimeout(2)
            connection.connect(str(path))
            if peer_uid(connection) != 0:
                raise PermissionError('binding helper must belong to the administrator')
            connection.sendall(PROTOCOL + name.encode('ascii'))
            flags = getattr(socket, 'MSG_CMSG_CLOEXEC', 0)
            message, ancdata, message_flags, _ = connection.recvmsg(2, socket.CMSG_SPACE(array('i').itemsize), flags)
        for level, kind, value in ancdata:
            if level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS:
                items = array('i')
                size = items.itemsize
                items.frombytes(value[:len(value) // size * size])
                descriptors.extend(items)
        if message != b'+' or len(descriptors) != 1 or message_flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC):
            raise PermissionError('binding helper refused the request')
        # Ownership is transferred to the socket only after construction succeeds.
        os.set_inheritable(descriptors[0], False)
        bound = socket.socket(fileno=descriptors[0])
        descriptors.clear()
        try:
            if (bound.family != socket.AF_INET or bound.type != socket.SOCK_STREAM
                    or bound.getsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, MAX_REQUEST).rstrip(b'\0')
                    != name.encode('ascii')):
                raise PermissionError('binding helper returned the wrong socket')
        except BaseException:
            bound.close()
            raise
        return bound
    finally:
        for fd in descriptors:
            os.close(fd)


def serve(uid, interfaces, seconds=900, maximum=128):
    if not hasattr(os, 'geteuid') or os.geteuid() != 0:
        raise PermissionError('start the binding helper from an administrative terminal')
    if not (1 <= uid < 65534 and 10 <= seconds <= 900 and 1 <= maximum <= 256):
        raise ValueError('expected a dedicated user and a bounded trial')
    if len(interfaces) != 2 or len(set(interfaces)) != 2 or any(
            not re.fullmatch(r'[A-Za-z0-9_.-]{1,15}', name) for name in interfaces):
        raise ValueError('choose exactly two different network interfaces')
    for name in interfaces:
        socket.if_nametoindex(name)
    allowed = frozenset(name.encode('ascii') for name in interfaces)
    with tempfile.TemporaryDirectory(prefix='smart-routing-bind-', dir='/tmp') as work:
        path = Path(work) / 'bind.sock'
        with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as listener:
            listener.bind(str(path))
            os.chown(path, uid, -1)
            path.chmod(0o600)
            Path(work).chmod(0o711)
            listener.listen(4)
            print(str(path), flush=True)
            deadline = time.monotonic() + seconds
            handled = 0
            while handled < maximum:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                listener.settimeout(min(1, remaining))
                try:
                    connection, _ = listener.accept()
                except TimeoutError:
                    continue
                with connection:
                    try:
                        handled += send_bound_socket(connection, uid, allowed)
                    except OSError:
                        continue


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('uid', type=int)
    parser.add_argument('first')
    parser.add_argument('second')
    parser.add_argument('--seconds', type=int, default=900)
    parser.add_argument('--maximum', type=int, default=128)
    args = parser.parse_args()

    def stop(_signal, _frame):
        raise KeyboardInterrupt

    signals = [signal.SIGTERM]
    if hasattr(signal, 'SIGHUP'):
        signals.append(signal.SIGHUP)
    previous = {sig: signal.signal(sig, stop) for sig in signals}
    try:
        serve(args.uid, (args.first, args.second), args.seconds, args.maximum)
    except KeyboardInterrupt:
        return
    except (OSError, ValueError, AttributeError) as exc:
        parser.exit(2, 'Binding helper unavailable: ' + type(exc).__name__ + '\n')
    finally:
        for sig, handler in previous.items():
            signal.signal(sig, handler)


if __name__ == '__main__':
    main()

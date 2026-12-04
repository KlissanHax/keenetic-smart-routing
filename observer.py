import argparse
import json
import os
import queue
import select
import secrets
import signal
import socket
import struct
import threading
import time

from diagnose import diagnose
from process_identity import read_identity
from dns_reply import dns_error_from_frame
from dns_match import QueryMatcher
from domain_policy import excluded_from_vpn, onion_name
from stop_control import open_control_dir, consume_stop, eligible_instance
# Load modules that the upstream probe imports lazily before dropping rights.
# The installation directory need not be readable by the unprivileged account.
import core.testers.isp_detector  # noqa: F401
import core.testers.tls_tester  # noqa: F401

events = queue.Queue(maxsize=256)
stop = threading.Event()
records = 0
record_limit = 5000
log_bytes = 0
log_byte_limit = 4 * 1024 * 1024
log_byte_limit_reached = False
log_write_failed = False
log_lock = threading.Lock()


def compact_seen(cache, now, next_prune, ttl):
    """Avoid an O(capacity) scan for every packet during a name flood."""
    if len(cache) >= 4096 and now >= next_prune:
        return {key: value for key, value in cache.items() if now - value < ttl}, now + 30
    return cache, next_prune


class PacketRateGuard:
    """Stop processing if a fixed one-second window exceeds its packet budget."""
    def __init__(self, maximum, now):
        self.maximum = maximum
        self.window = now
        self.count = 0

    def record(self, now):
        if now < self.window or now - self.window >= 1:
            self.window = now
            self.count = 0
        self.count += 1
        return self.count > self.maximum


def control_state(fd, token):
    """An unavailable configured stop channel terminates observation safely."""
    try:
        return 'requested' if consume_stop(fd, token) else 'waiting'
    except (OSError, ValueError):
        return 'error'


def log_event(stage, domain, result=''):
    global records, log_bytes, log_byte_limit_reached, log_write_failed
    with log_lock:
        if records >= record_limit:
            stop.set()
            return
        line = '%s %s %s %s' % (time.strftime('%Y-%m-%d %H:%M:%S'), stage, domain, result)
        size = len((line + '\n').encode('utf-8'))
        if log_bytes + size > log_byte_limit:
            log_byte_limit_reached = True
            stop.set()
            return
        try:
            print(line, flush=True)
        except (OSError, ValueError):
            log_write_failed = True
            stop.set()
            return
        log_bytes += size
        records += 1
        if records >= record_limit: stop.set()

def worker():
    while not stop.is_set():
        try:
            domain = events.get(timeout=0.25)
        except queue.Empty:
            continue
        try:
            # A stop may have arrived while waiting for an item.  In-flight
            # probes cannot be interrupted here, but queued ones must not start.
            if stop.is_set():
                continue
            result = diagnose(domain)
            log_event('result', domain, json.dumps(result, ensure_ascii=True, separators=(',', ':')))
        except Exception as e:
            log_event('result', domain, 'probe_error:' + type(e).__name__)
        finally:
            events.task_done()


def start_worker(passive_only):
    if not passive_only:
        threading.Thread(target=worker, daemon=True).start()


def dispatch_observation(domain, now, seen, passive_only):
    log_event('seen', domain)
    if stop.is_set():
        return
    if passive_only or excluded_from_vpn(domain) or onion_name(domain):
        seen[domain] = now
        return
    try:
        events.put_nowait(domain)
        seen[domain] = now
        log_event('queued', domain)
    except queue.Full:
        log_event('dropped', domain, 'queue_full')
        # Avoid flooding the log on retries; allow another attempt in a minute.
        seen[domain] = now - 3540

def name_from_query(packet):
    if len(packet) < 42 or packet[12:14] != b'\x08\x00': return None
    ip = 14
    if packet[ip] >> 4 != 4 or packet[ip+9] != 17: return None
    ihl = (packet[ip] & 15) * 4
    if ihl < 20 or struct.unpack('!H', packet[ip+6:ip+8])[0] & 0x3fff: return None
    ip_length = struct.unpack('!H', packet[ip+2:ip+4])[0]
    if ip_length < ihl + 20 or ip + ip_length > len(packet): return None
    udp = ip + ihl
    if len(packet) < udp + 20: return None
    if struct.unpack('!H', packet[udp+2:udp+4])[0] != 53: return None
    udp_length = struct.unpack('!H', packet[udp+4:udp+6])[0]
    if udp_length < 20 or udp + udp_length > ip + ip_length: return None
    dns = packet[udp+8:udp+udp_length]
    if dns[2] & 0xf8 or dns[4:6] != b'\x00\x01': return None
    p, parts = 12, []
    terminated = False
    while p < len(dns):
        n = dns[p]; p += 1
        if not n:
            terminated = True
            break
        if n > 63 or p+n > len(dns): return None
        try: label = dns[p:p+n].decode('ascii').lower()
        except UnicodeError: return None
        if (not label[0].isalnum() or not label[-1].isalnum()
                or not all(c.isalnum() or c == '-' for c in label)): return None
        parts.append(label)
        p += n
    if not terminated or p + 4 > len(dns): return None
    name = '.'.join(parts)
    if len(parts) < 2 or len(name) > 253 or name.endswith(('.lan','.local','.arpa','.home','.internal','.localhost')): return None
    return name


def maybe_udp_dns(packet):
    """Cheap prefilter only; full validation remains in the DNS parsers."""
    if len(packet) < 42 or packet[12:14] != b'\x08\x00' or packet[14] >> 4 != 4 or packet[23] != 17:
        return False
    ihl = (packet[14] & 15) * 4
    udp = 14 + ihl
    if ihl < 20 or udp + 4 > len(packet):
        return False
    source, destination = struct.unpack('!HH', packet[udp:udp + 4])
    return source == 53 or destination == 53


def validate_drop_ids(uid, gid):
    for value in (uid, gid):
        if not isinstance(value, int) or isinstance(value, bool) or not 1 <= value <= 2147483647:
            raise ValueError('UID and GID must be non-root positive integers')


def verify_drop_ids(uid, gid):
    if not hasattr(os, 'getresuid') or not hasattr(os, 'getresgid'):
        raise RuntimeError('saved user and group IDs cannot be verified')
    if os.getresuid() != (uid, uid, uid) or os.getresgid() != (gid, gid, gid) or os.getgroups():
        raise RuntimeError('user or supplementary group privileges were not dropped')


def argument_parser():
    parser = argparse.ArgumentParser(description='Experimental bounded DNS observer.')
    parser.add_argument('--uid', type=int, default=None, help='pre-provisioned non-root UID')
    parser.add_argument('--gid', type=int, default=None, help='pre-provisioned non-root GID')
    parser.add_argument('--observe-dns-errors', action='store_true', help='also log unverified passive DNS NXDOMAIN/SERVFAIL replies')
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--passive-only', dest='passive_only', action='store_true',
                      help='observe DNS only (default)')
    mode.add_argument('--active-probes', dest='passive_only', action='store_false',
                      help='explicitly enable outgoing DNS/HTTPS probes of observed domains')
    parser.set_defaults(passive_only=True)
    parser.add_argument('--control-dir', help='optional pre-created private directory for cooperative stop requests')
    parser.add_argument('--duration-seconds', type=int, default=14400, help='bounded run duration: 30 to 14400 seconds')
    parser.add_argument('--max-records', type=int, default=5000, help='bounded log records: 50 to 5000')
    parser.add_argument('--max-packets-per-second', type=int, default=2000,
                        help='stop on excess packets in one fixed second: 100 to 50000 (default 2000)')
    return parser


def main(argv=None):
    global record_limit
    parser = argument_parser()
    args = parser.parse_args(argv)
    if (args.uid is None) != (args.gid is None):
        parser.error('specify both --uid and --gid, or neither')
    if (not 30 <= args.duration_seconds <= 14400 or not 50 <= args.max_records <= 5000
            or not 100 <= args.max_packets_per_second <= 50000):
        parser.error('duration, record or packet-rate limit out of range')
    record_limit = args.max_records
    uid = args.uid if args.uid is not None else 65534
    gid = args.gid if args.gid is not None else 65534
    try:
        validate_drop_ids(uid, gid)
    except ValueError as exc:
        parser.error(str(exc))
    if not hasattr(os, 'getresuid') or not hasattr(os, 'getresgid'):
        raise RuntimeError('saved user and group IDs cannot be verified')
    seen = {}
    reply_seen = {}
    matcher = QueryMatcher() if args.observe_dns_errors else None
    next_seen_prune = 0
    next_reply_prune = 0
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
    os.setgroups([])
    os.setgid(gid)
    os.setuid(uid)
    verify_drop_ids(uid, gid)
    with open('/proc/self/status') as f:
        status = f.read()
    if 'CapEff:\t0000000000000000' not in status:
        raise RuntimeError('effective capabilities were not dropped')
    control_fd = open_control_dir(args.control_dir) if args.control_dir else None
    control_token = secrets.token_hex(16) if control_fd is not None else None
    identity = read_identity(os.getpid())
    control_identity = {'stage': 'started', 'pid': os.getpid(), 'identity': identity, 'control_token': control_token}
    if control_fd is not None and not eligible_instance(control_identity):
        os.close(control_fd)
        sock.close()
        parser.exit(1, 'Observer not started: instance could not be verified for stop control.\n')
    print('observer started uid=%d caps=0; DNS only; auto-add disabled' % os.getuid(), flush=True)
    if args.uid is None:
        print('WARNING: default nobody UID/GID may be shared with other services', flush=True)
    skipped_capacity = {'queries': 0, 'dns_replies': 0}
    traffic_counts = {'packets': 0, 'dns_queries': 0, 'dns_errors': 0, 'matched_dns_errors': 0}
    mode = 'passive' if args.passive_only else 'active'
    lifecycle = json.dumps({'pid': os.getpid(), 'identity': identity, 'control_token': control_token, 'mode': mode}, separators=(',', ':'))
    log_event('started', '-', lifecycle)
    interrupted = [None]
    def handle_signal(signum, _frame):
        interrupted[0] = signum
    signal.signal(signal.SIGTERM, handle_signal)
    signal.signal(signal.SIGINT, handle_signal)
    start_worker(args.passive_only)
    deadline = time.monotonic() + args.duration_seconds
    next_heartbeat = time.monotonic() + 60
    next_control_identity_check = time.monotonic() + 5
    rate_guard = PacketRateGuard(args.max_packets_per_second, time.monotonic())
    packet_rate_exceeded = False
    control_requested = False
    control_failed = False
    capture_failed = False
    while not stop.is_set() and interrupted[0] is None and time.monotonic() < deadline:
        try:
            ready = select.select([sock], [], [], 5)[0]
        except (OSError, ValueError):
            capture_failed = interrupted[0] is None
            break
        if interrupted[0] is not None:
            break
        now = time.monotonic()
        if matcher is not None:
            matcher.prune(now)
        if control_fd is not None:
            if now >= next_control_identity_check:
                if not eligible_instance(control_identity):
                    log_event('control_error', '-', 'observer_stopping')
                    control_failed = True
                    break
                next_control_identity_check = now + 5
            state = control_state(control_fd, control_token)
            if state == 'requested':
                control_requested = True
                break
            if state == 'error':
                log_event('control_error', '-', 'observer_stopping')
                control_failed = True
                break
        if now >= next_heartbeat:
            heartbeat = json.dumps({'pid': os.getpid(), 'identity': identity, 'control_token': control_token, 'mode': mode,
                                    'skipped_capacity': skipped_capacity, 'traffic_counts': traffic_counts}, separators=(',', ':'))
            log_event('heartbeat', '-', heartbeat)
            next_heartbeat = now + 60
        if not ready: continue
        try:
            packet = sock.recv(65535)
        except OSError:
            capture_failed = interrupted[0] is None
            break
        traffic_counts['packets'] += 1
        if rate_guard.record(time.monotonic()):
            packet_rate_exceeded = True
            break
        if not maybe_udp_dns(packet):
            continue
        if args.observe_dns_errors:
            matched = matcher.observe(packet, now)
            reply = dns_error_from_frame(packet)
            if reply:
                traffic_counts['dns_errors'] += 1
                if matched is True:
                    traffic_counts['matched_dns_errors'] += 1
                reply_key = (reply['domain'], reply['type'], reply['response'], matched)
                if now - reply_seen.get(reply_key, -61) >= 60:
                    reply_seen, next_reply_prune = compact_seen(reply_seen, now, next_reply_prune, 60)
                    if len(reply_seen) < 4096:
                        reply_seen[reply_key] = now
                        log_event('dns_reply', reply['domain'], json.dumps({'type': reply['type'], 'response': reply['response'],
                                                                           'query_match': matched is True}, separators=(',', ':')))
                    else:
                        skipped_capacity['dns_replies'] += 1
        domain = name_from_query(packet)
        if domain:
            traffic_counts['dns_queries'] += 1
        if domain and now - seen.get(domain, -3601) >= 3600:
            seen, next_seen_prune = compact_seen(seen, now, next_seen_prune, 3600)
            if len(seen) >= 4096:
                skipped_capacity['queries'] += 1
                continue
            dispatch_observation(domain, now, seen, args.passive_only)
    reason = ('control' if control_requested else 'control_error' if control_failed else 'capture_error' if capture_failed else 'signal' if interrupted[0] is not None else
              'packet_rate_limit' if packet_rate_exceeded else 'log_write_error' if log_write_failed else
              'log_byte_limit' if log_byte_limit_reached else
              'log_limit' if stop.is_set() else 'time_limit')
    stop.set()
    if control_fd is not None:
        os.close(control_fd)
    try:
        sock.close()
    except OSError:
        pass
    with log_lock:
        print('%s stopped - %s' % (time.strftime('%Y-%m-%d %H:%M:%S'),
                                  json.dumps({'pid': os.getpid(), 'identity': identity, 'reason': reason, 'control_token': control_token, 'mode': mode,
                                              'skipped_capacity': skipped_capacity, 'traffic_counts': traffic_counts}, separators=(',', ':'))), flush=True)


if __name__ == "__main__":
    main()

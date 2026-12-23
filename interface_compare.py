"""Explicit, short-lived HTTPS comparison on two Linux interfaces.

This program opens bound sockets and does not modify routes or DNS. It must be
run explicitly with sufficient privileges for SO_BINDTODEVICE; it is not part
of the unprivileged background observer.
"""
import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
import http.client
import ipaddress
import json
import re
import socket
import ssl
import subprocess
import sys
from pathlib import Path
import time
from urllib.parse import urljoin, urlsplit
from domain_policy import excluded_from_vpn, onion_name


def public_ipv4(host):
    records = socket.getaddrinfo(host, 443, socket.AF_INET, socket.SOCK_STREAM)
    addresses = []
    seen = set()
    for record in records:
        address = record[4][0]
        if address not in seen:
            if len(addresses) >= 64:
                raise ValueError('DNS address limit exceeded')
            addresses.append(address)
            seen.add(address)
    if not addresses or any(not ipaddress.ip_address(a).is_global or ipaddress.ip_address(a).is_multicast for a in addresses):
        raise ValueError("unresolved or non-public destination")
    return addresses[0]


def redirect_host(host, location):
    if not location or len(location) > 2048:
        return None
    try:
        parts = urlsplit(urljoin("https://" + host + "/", location))
        if parts.scheme not in ("http", "https") or not parts.hostname or parts.username or parts.password:
            return None
        name = parts.hostname.lower()
        return name if re.fullmatch(r"[a-z0-9.-]{1,253}", name) else None
    except ValueError:
        return None


class BindingUnverified(OSError):
    """Local validation failure, never a remote transport failure."""


class TargetResolutionFailed(OSError):
    """The system resolver failed to return a usable IPv4 address for the site."""


class ExitResolutionFailed(OSError):
    """The system resolver failed to return an address for the egress check."""


RESOLVER_EXIT_CODES = {3: TargetResolutionFailed, 4: ExitResolutionFailed}


def verify_binding(raw, interface):
    try:
        bound = raw.getsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, 16)
    except OSError as exc:
        raise BindingUnverified('cannot read socket interface') from exc
    expected = interface.encode('ascii')
    if not expected or bound not in (expected, expected + b'\0'):
        raise BindingUnverified('socket interface mismatch')


def primary_ipv4(raw, interface):
    """Linux SIOCGIFADDR. Keep the local address out of diagnostics."""
    import fcntl
    import struct
    name = interface.encode('ascii')
    if not 1 <= len(name) <= 15 or b'\0' in name:
        raise BindingUnverified('invalid device name')
    reply = fcntl.ioctl(raw.fileno(), 0x8915, struct.pack('256s', name))
    if struct.unpack_from('=H', reply, 16)[0] != socket.AF_INET:
        raise BindingUnverified('missing interface IPv4')
    return socket.inet_ntoa(reply[20:24])


def verify_source(raw, interface):
    """Conservatively decline aliases and sockets with no assigned source."""
    try:
        source = raw.getsockname()[0]
        if source != '0.0.0.0' and source == primary_ipv4(raw, interface):
            return
    except (OSError, ImportError, ValueError) as exc:
        raise BindingUnverified('cannot verify socket source') from exc
    raise BindingUnverified('socket source mismatch')


@contextmanager
def open_interface_socket(interface, binding_socket=None):
    if binding_socket is not None:
        from binding_helper import request_bound_socket
        with request_bound_socket(binding_socket, interface) as raw:
            yield raw
        return
    if not hasattr(socket, "SO_BINDTODEVICE"):
        raise BindingUnverified("interface binding is unavailable")
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as raw:
        raw.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, interface.encode("ascii") + b"\0")
        yield raw


def request(interface, host, address, read_body=False, *, attempt=None, binding_socket=None):
    target = ipaddress.ip_address(address)
    if target.version != 4 or not target.is_global or target.is_multicast:
        raise ValueError("non-public destination")
    with open_interface_socket(interface, binding_socket) as raw:
        raw.settimeout(5)
        verify_binding(raw, interface)
        try:
            raw.connect((address, 443))
        finally:
            # Even a timeout must not become evidence if binding was lost.
            verify_binding(raw, interface)
            verify_source(raw, interface)
        with ssl.create_default_context().wrap_socket(raw, server_hostname=host) as tls:
            request_bytes = ("GET / HTTP/1.1\r\nHost: " + host +
                             "\r\nUser-Agent: network-observer/0.1\r\nConnection: close\r\n\r\n").encode("ascii")
            tls.sendall(request_bytes)
            response = http.client.HTTPResponse(tls)
            response.begin()
            if attempt is not None and response.getheader("cf-mitigated", "").strip().lower() == "challenge":
                attempt["browser_challenge"] = True
            body = response.read(100).decode("ascii").strip() if read_body else (
                redirect_host(host, response.getheader("Location"))
                if response.status in (301, 302, 303, 307, 308) else None)
            return response.status, body


def egress(interface, host, address, **binding):
    status, body = request(interface, host, address, read_body=True, **binding)
    address = ipaddress.ip_address(body)
    if status != 200 or address.version != 4 or not address.is_global or address.is_multicast:
        raise ValueError("egress service did not return a public IP")
    return body


def review_hint(observations, egress_distinct):
    """Flag a repeatable difference for review; never authorize a route."""
    if egress_distinct is not True or len(observations) != 2:
        return "insufficient_evidence"
    if any(item.get("egress_stable") is not True for item in observations):
        return "insufficient_evidence"
    first = observations[0].get("attempts", [])
    second = observations[1].get("attempts", [])
    if any(attempt.get("browser_challenge") is True for attempt in first + second):
        return "browser_challenge"
    if len(first) < 2 or len(second) < 2:
        return "insufficient_evidence"
    for attempts in (first, second):
        statuses = [a.get("http_status") for a in attempts]
        if any(not isinstance(status, int) for status in statuses) or len(set(statuses)) != 1:
            return "inconsistent_or_incomplete"
    if any(a.get("redirect_host") for a in first + second):
        return "redirect_requires_separate_check"
    if (all(a.get("http_status") in (403, 451) for a in first)
            and all(isinstance(a.get("http_status"), int) and 200 <= a["http_status"] < 300 for a in second)):
        return "repeated_difference_review_manually"
    return "no_matching_pattern"


def measure(domain, first, second, repeats=2, target_address=None, *, binding_socket=None):
    started_at = datetime.now(timezone.utc).isoformat()
    if first == second:
        raise ValueError("interfaces must differ")
    if repeats not in (1, 2, 3):
        raise ValueError("repeat count must be 1 to 3")
    for interface in (first, second):
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", interface):
            raise ValueError("invalid interface name")
        socket.if_nametoindex(interface)
    if not isinstance(domain, str) or len(domain) > 253:
        raise ValueError("expected a domain name")
    domain = domain.lower()
    if domain.endswith("."):
        domain = domain[:-1]
    if excluded_from_vpn(domain):
        raise ValueError(".ru domains are excluded from VPN comparisons")
    if onion_name(domain):
        raise ValueError(".onion names require Tor and are not ordinary DNS targets")
    labels = domain.split(".")
    if len(labels) < 2 or any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in labels):
        raise ValueError("expected a domain name")
    if target_address is not None:
        candidate = ipaddress.ip_address(target_address)
        if candidate.version != 4 or not candidate.is_global or candidate.is_multicast:
            raise ValueError("explicit destination must be a public IPv4 address")
        target_address = str(candidate)
    check_host = "api.ipify.org"
    try:
        check_ip = public_ipv4(check_host)
    except (socket.gaierror, ValueError) as exc:
        raise ExitResolutionFailed() from exc
    try:
        target_ip = target_address if target_address is not None else public_ipv4(domain)
    except (socket.gaierror, ValueError) as exc:
        raise TargetResolutionFailed() from exc
    observations = []
    binding = {'binding_socket': binding_socket} if binding_socket is not None else {}
    rate_limited = False
    for interface in (first, second):
        observation = {"interface": interface}
        if rate_limited:
            observation.update({"error": "RateLimited", "_egress": None})
            observations.append(observation)
            continue
        try:
            before = egress(interface, check_host, check_ip, **binding)
            attempts = []
            for _ in range(repeats):
                started = time.monotonic()
                try:
                    attempt = {}
                    status, target = request(interface, domain, target_ip, attempt=attempt, **binding)
                    attempt["http_status"] = status
                    if target:
                        attempt["redirect_host"] = target
                except BindingUnverified:
                    raise
                except (OSError, ValueError, http.client.HTTPException) as exc:
                    attempt = {"error": type(exc).__name__}
                attempt['elapsed_ms'] = round((time.monotonic() - started) * 1000)
                attempts.append(attempt)
                if attempt.get('http_status') == 429:
                    rate_limited = True
                    break
                if attempt.get('browser_challenge'):
                    break
            observation["attempts"] = attempts
            after = egress(interface, check_host, check_ip, **binding)
            observation["egress_stable"] = before == after
            observation["_egress"] = before if before == after else None
        except (OSError, ValueError, http.client.HTTPException) as exc:
            observation.update({"error": type(exc).__name__, "_egress": None})
        observations.append(observation)
    first_ip, second_ip = (item.pop("_egress") for item in observations)
    distinct = first_ip != second_ip if first_ip and second_ip else None
    return {"domain": domain, "started_at": started_at, "observations": observations,
            "egress_distinct": distinct, "review_hint": review_hint(observations, distinct),
            "automatic_route_change": False,
            "dns_route": "target_address_explicit" if target_address is not None else "system_default_unverified",
            "target_address": target_ip,
            "note": "HTTPS root only; elapsed_ms covers TCP, TLS and response headers, not DNS lookup or download speed. Interface binding and egress checks do not prove the path of other traffic or the cause of an error."}


def bounded_measure(domain, first, second, *, timeout_seconds=45, target_address=None, cancelled=None, binding_socket=None):
    """Run one comparison in a child that can be stopped on timeout or interrupt."""
    deadline = time.monotonic() + timeout_seconds
    if cancelled is not None and cancelled():
        raise InterruptedError('comparison stopped')
    command = [sys.executable, '-E', '-s', '-S', '-B', str(Path(__file__).resolve()), domain, first, second]
    if target_address is not None:
        command.extend(['--address', target_address])
    if binding_socket is not None:
        command.extend(['--binding-socket', str(binding_socket)])
    proc = subprocess.Popen(command,
                            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        if cancelled is None:
            stdout, _stderr = proc.communicate(timeout=timeout_seconds)
        else:
            while True:
                if cancelled():
                    raise InterruptedError('comparison stopped')
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise subprocess.TimeoutExpired(command, timeout_seconds)
                try:
                    stdout, _stderr = proc.communicate(timeout=min(remaining, 1))
                    break
                except subprocess.TimeoutExpired:
                    continue
    except BaseException:
        try:
            proc.kill()
        except OSError:
            pass
        proc.communicate()
        raise
    if proc.returncode in RESOLVER_EXIT_CODES:
        raise RESOLVER_EXIT_CODES[proc.returncode]()
    if proc.returncode != 0:
        raise OSError('comparison process failed')
    if len(stdout) > 65536:
        raise ValueError('comparison output too large')
    return json.loads(stdout.decode('utf-8'))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("domain")
    parser.add_argument("first_interface")
    parser.add_argument("second_interface")
    parser.add_argument("--repeats", type=int, choices=(1, 2, 3), default=2)
    parser.add_argument("--address", help="explicit public IPv4 destination; certificate still checked for domain")
    parser.add_argument('--binding-socket', type=Path, help='optional local socket for the bounded Linux binding trial')
    args = parser.parse_args()
    try:
        print(json.dumps(measure(args.domain, args.first_interface, args.second_interface, args.repeats,
                                 target_address=args.address, binding_socket=args.binding_socket), ensure_ascii=False, indent=2))
    except (TargetResolutionFailed, ExitResolutionFailed) as exc:
        for code, error in RESOLVER_EXIT_CODES.items():
            if isinstance(exc, error):
                parser.exit(code, "Comparison failed: " + error.__name__ + "\n")
    except (OSError, ValueError) as exc:
        parser.exit(1, "Comparison failed: " + type(exc).__name__ + "\n")


if __name__ == "__main__":
    main()

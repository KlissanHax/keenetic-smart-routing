"""Read-only diagnostics for known domains using zapret-gui's probe module."""

import argparse
import http.client
import ipaddress
import json
import re
import socket
import ssl
import time
from urllib.parse import urljoin, urlsplit

from core.testers.probe import probe_domain
from export_selection import domain_name


def resolve(domain):
    try:
        records = socket.getaddrinfo(domain, 443, type=socket.SOCK_STREAM)
        addresses = set()
        for item in records:
            addresses.add(item[4][0])
            if len(addresses) > 64:
                return {"addresses": [], "error": {"code": "address_limit", "message": "DNS address limit exceeded"}}
        return {"addresses": sorted(addresses), "error": None}
    except socket.gaierror as exc:
        return {"addresses": [], "error": {"code": exc.errno, "message": str(exc)}}


def fetch_redirects(domain, limit=3):
    """Fetch only public HTTPS hosts, report host and status without URL paths."""
    url = "https://" + domain + "/"
    hops = []
    for _ in range(limit + 1):
        try:
            parts = urlsplit(url)
            host = parts.hostname
            valid_port = parts.port in (None, 443)
        except ValueError:
            hops.append({"error": "unsupported_redirect"})
            break
        if parts.scheme != "https" or not host or not valid_port or parts.username or parts.password:
            hops.append({"error": "unsupported_redirect"})
            break
        if host != domain and not host.endswith("." + domain):
            hops.append({"host": host, "error": "cross_domain_redirect_not_followed"})
            break
        try:
            addresses = resolve(host)["addresses"]
            if not addresses or any(not ipaddress.ip_address(ip).is_global or ipaddress.ip_address(ip).is_multicast for ip in addresses):
                hops.append({"host": host, "error": "non_public_or_unresolved"})
                break
            path = parts.path or "/"
            if parts.query:
                path += "?" + parts.query
            # Connect to the checked address, avoiding a second DNS lookup that
            # could otherwise return a private address after validation.
            with socket.create_connection((addresses[0], 443), timeout=4) as raw:
                with ssl.create_default_context().wrap_socket(raw, server_hostname=host) as tls:
                    connection = http.client.HTTPSConnection(host, timeout=4)
                    connection.sock = tls
                    connection.request("GET", path, headers={"User-Agent": "Mozilla/5.0", "Connection": "close"})
                    response = connection.getresponse()
                    location = response.getheader("Location")
                    hops.append({"host": host, "status": response.status})
                    connection.close()
            if response.status not in (301, 302, 303, 307, 308) or not location:
                break
            url = urljoin(url, location)
        except (OSError, ValueError, http.client.HTTPException) as exc:
            hops.append({"host": host, "error": type(exc).__name__})
            break
    return hops


def diagnose(domain, retries=2):
    domain = domain_name(domain)
    dns = resolve(domain)
    attempts = []
    if dns['error'] and dns['error'].get('code') == 'address_limit':
        return {"domain": domain, "dns": dns,
                "attempts": [{"code": "too_many_dns_addresses", "detail": "DNS address limit exceeded; result inconclusive"}],
                "http": [], "route": "system_default_unverified",
                "note": "Result is not proof of blocking or geolocation."}
    for attempt in range(retries):
        if attempt:
            time.sleep(1)
        try:
            result = probe_domain(domain, timeout=4)
            status = re.search(r"HTTP/\S+\s+(\d{3})", result.detail or "")
            http_status = int(status.group(1)) if status else None
            code = result.code
            detail = result.detail
            if code == "dns_block":
                code = "dns_name_unresolved" if dns["error"] and dns["error"]["code"] == socket.EAI_NONAME else "dns_error"
            if code == "tls_mitm":
                code = "tls_certificate_error"
                detail = "certificate verification failed; cause not established"
            if code == "ok" and http_status is not None and http_status >= 400:
                code = "http_error_status"
            attempts.append({"code": code, "http_status": http_status,
                             "connected_ip": result.connected_ip, "detail": detail})
            if http_status == 429:
                break
            if result.ok and http_status is not None and http_status < 400:
                break
        except Exception as exc:
            attempts.append({"code": "probe_error", "detail": type(exc).__name__})
    redirects = (fetch_redirects(domain) if not any(a.get('http_status') == 429 for a in attempts)
                 and any(a.get('http_status') in (301, 302, 303, 307, 308, 403, 451) for a in attempts) else [])
    return {"domain": domain, "dns": dns, "attempts": attempts, "http": redirects,
            "route": "system_default_unverified", "note": "Result is not proof of blocking or geolocation."}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Check explicitly named domains without changing routes.")
    parser.add_argument("domains", nargs="+")
    args = parser.parse_args()
    try:
        names = [domain_name(name) for name in args.domains]
    except ValueError as exc:
        parser.error(str(exc))
    for name in names:
        print(json.dumps(diagnose(name), ensure_ascii=False), flush=True)

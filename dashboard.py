"""Read-only local preview of a saved queue, with no scanner controls."""
import argparse
import base64
import binascii
import ipaddress
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import secrets
from urllib.parse import parse_qsl, urlsplit

from static_report import render
from process_hint import inspect_observer, latest_lifecycle, lifecycle_freshness
from report import summarize
from review_queue import make_queue, attach_available
from comparison_store import load_directory
from inventory_diff import load_snapshot, normalize, open_regular_file, read_bounded_file
from rule_review import review_groups
from export_selection import domain_name

MAX_QUEUE_BYTES = 5 * 1024 * 1024
MAX_LOG_TAIL_BYTES = 64 * 1024
MAX_LOG_LINES = 30
MAX_LOG_LINE_CHARS = 1000
MAX_INVENTORY_BYTES = 65536


def read_inventory_summary(path):
    data = read_bounded_file(path, MAX_INVENTORY_BYTES)
    item = json.loads(data.decode('utf-8-sig'))
    if (not isinstance(item, dict) or item.get('network_changes') is not False
            or not isinstance(item.get('created_at'), str) or len(item['created_at']) > 40
            or not isinstance(item.get('groups'), list) or len(item['groups']) > 100):
        raise ValueError('invalid inventory summary')
    for group in item['groups']:
        if not isinstance(group, dict) or set(group) != {'entry_count', 'ru_count', 'route_count'}:
            raise ValueError('invalid inventory counts')
        if any(not isinstance(value, int) or isinstance(value, bool) or not 0 <= value <= 100000
               for value in group.values()) or group['ru_count'] > group['entry_count']:
            raise ValueError('invalid inventory counts')
    return item


def read_inventory_full(path):
    snapshot = load_snapshot(path)
    parsed = normalize(snapshot)
    created = snapshot.get('created_at')
    if not isinstance(created, str) or len(created) > 40:
        raise ValueError('invalid snapshot timestamp')
    if sum(len(g['entries']) + len(g['excluded_entries']) for g in parsed.values()) > 5000:
        raise ValueError('inventory exceeds dashboard display limit')
    return {'created_at': created, 'groups': parsed}


def read_dns_comparison(path):
    raw = read_bounded_file(path, 65536)
    data = json.loads(raw.decode('utf-8-sig'))
    if (not isinstance(data, dict) or data.get('network_changes') is not False
            or data.get('question_type') not in ('A', 'AAAA') or not isinstance(data.get('created_at'), str)
            or len(data['created_at']) > 40 or domain_name(data.get('domain')) != data['domain']
            or not isinstance(data.get('results'), list) or len(data['results']) != 2):
        raise ValueError('invalid DNS comparison')
    for item in data['results']:
        if not isinstance(item, dict) or not isinstance(item.get('interface'), str) or not 1 <= len(item['interface']) <= 15:
            raise ValueError('invalid DNS observation')
        if 'error' in item:
            if not isinstance(item['error'], str) or len(item['error']) > 80:
                raise ValueError('invalid DNS error')
        else:
            result = item.get('result')
            if (not isinstance(result, dict) or not isinstance(result.get('rcode'), int) or isinstance(result['rcode'], bool)
                    or not 0 <= result['rcode'] <= 15 or not isinstance(result.get('truncated'), bool)
                    or result.get('answers_validated') is not False):
                raise ValueError('invalid DNS response')
    if not isinstance(data.get('resolver'), str):
        raise ValueError('invalid resolver')
    resolver = ipaddress.ip_address(data['resolver'])
    if resolver.version != 4 or not resolver.is_global:
        raise ValueError('invalid resolver')
    return data


def read_dns_answers(path):
    data = json.loads(read_bounded_file(path, 65536).decode('utf-8-sig'))
    if (not isinstance(data, dict) or data.get('network_changes') is not False
            or data.get('automatic_route_change') is not False
            or domain_name(data.get('domain')) != data['domain']
            or not isinstance(data.get('created_at'), str) or len(data['created_at']) > 40
            or not isinstance(data.get('results'), list) or len(data['results']) != 2):
        raise ValueError('invalid DNS answer comparison')
    for item in data['results']:
        if not isinstance(item, dict) or not isinstance(item.get('resolver'), str):
            raise ValueError('invalid resolver')
        resolver = ipaddress.ip_address(item['resolver'])
        if resolver.version != 4 or resolver.is_unspecified or resolver.is_multicast:
            raise ValueError('invalid resolver')
        if 'error' in item:
            if not isinstance(item['error'], str) or len(item['error']) > 80:
                raise ValueError('invalid DNS error')
        else:
            result = item.get('result')
            if (not isinstance(result, dict) or not isinstance(result.get('rcode'), int) or isinstance(result['rcode'], bool)
                    or not 0 <= result['rcode'] <= 15 or not isinstance(result.get('truncated'), bool)
                    or not isinstance(result.get('addresses'), list) or len(result['addresses']) > 128):
                raise ValueError('invalid DNS answers')
            if any(not isinstance(address, str) or ipaddress.ip_address(address).version != 4 for address in result['addresses']):
                raise ValueError('invalid DNS address')
            if result['truncated'] and result['addresses']:
                raise ValueError('truncated response cannot include parsed addresses')
    return data


def read_recent_events(path, limit=MAX_LOG_LINES):
    with open_regular_file(path) as source:
        source.seek(0, 2)
        end = source.tell()
        start = max(0, end - MAX_LOG_TAIL_BYTES)
        source.seek(start)
        data = source.read(MAX_LOG_TAIL_BYTES)
    lines = data.decode("utf-8", errors="replace").splitlines()
    if start and lines:
        lines = lines[1:]
    return [line[:MAX_LOG_LINE_CHARS] for line in lines[-limit:]]


class Dashboard(HTTPServer):
    def __init__(self, queue_path, port=0, log_path=None, observer_pid=None, queue_from_log=False, refresh_seconds=0, comparison_dir=None, inventory_path=None, inventory_full_path=None, dns_result_path=None, dns_answers_path=None):
        self.queue_path = Path(queue_path)
        self.queue_from_log = queue_from_log
        self.comparison_dir = Path(comparison_dir) if comparison_dir is not None else None
        self.inventory_path = Path(inventory_path) if inventory_path is not None else None
        self.inventory_full_path = Path(inventory_full_path) if inventory_full_path is not None else None
        self.dns_result_path = Path(dns_result_path) if dns_result_path is not None else None
        self.dns_answers_path = Path(dns_answers_path) if dns_answers_path is not None else None
        if self.inventory_path is not None and self.inventory_full_path is not None:
            raise ValueError('choose one inventory display mode')
        self.log_path = Path(log_path) if log_path is not None else None
        if observer_pid is not None and (not isinstance(observer_pid, int) or isinstance(observer_pid, bool) or not 1 <= observer_pid <= 4194304):
            raise ValueError("invalid observer PID")
        self.observer_pid = observer_pid
        if (not isinstance(refresh_seconds, int) or isinstance(refresh_seconds, bool)
                or (refresh_seconds != 0 and not 30 <= refresh_seconds <= 300)):
            raise ValueError("invalid refresh interval")
        self.refresh_seconds = refresh_seconds
        self.password = secrets.token_urlsafe(24)
        super().__init__(("127.0.0.1", port), Handler)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        # Paths and headers can contain private data; do not log requests.
        pass

    def reply(self, status, body):
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        if status == 401:
            self.send_header("WWW-Authenticate", 'Basic realm="Scanner", charset="UTF-8"')
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'")
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(data)
        self.close_connection = True

    def valid_host(self):
        hosts = self.headers.get_all("Host", [])
        return hosts == ["127.0.0.1:" + str(self.server.server_port)]

    def authenticated(self):
        values = self.headers.get_all("Authorization", [])
        if len(values) != 1 or not values[0].startswith("Basic "):
            return False
        try:
            supplied = base64.b64decode(values[0][6:].encode("ascii"), validate=True)
        except (ValueError, UnicodeError, binascii.Error):
            return False
        expected = ("viewer:" + self.server.password).encode("ascii")
        return secrets.compare_digest(supplied, expected)

    def do_GET(self):
        if not self.valid_host():
            return self.reply(400, "Invalid host")
        if not self.authenticated():
            return self.reply(401, "Authentication required")
        if len(self.path) > 2048:
            return self.reply(400, "Invalid query")
        try:
            parsed = urlsplit(self.path)
        except ValueError:
            return self.reply(400, "Invalid query")
        if parsed.path != "/" or parsed.scheme or parsed.netloc or parsed.fragment:
            return self.reply(404, "Not found")
        try:
            params = (parse_qsl(parsed.query, keep_blank_values=True, strict_parsing=True, max_num_fields=1)
                      if parsed.query else [])
            if params and params[0][0] != "q":
                raise ValueError("invalid parameter")
            search = params[0][1] if params else ""
            if len(search) > 100 or any(ord(ch) < 32 or ord(ch) == 127 for ch in search):
                raise ValueError("invalid search")
        except ValueError:
            return self.reply(400, "Invalid query")
        try:
            with open_regular_file(self.server.queue_path) as source:
                if self.server.queue_from_log:
                    source.seek(0, 2)
                    end = source.tell()
                    start = max(0, end - MAX_QUEUE_BYTES)
                    source.seek(start)
                    data = source.read(end - start)
                    if start:
                        newline = data.find(b"\n")
                        data = data[newline + 1:] if newline >= 0 else b""
                else:
                    data = source.read(MAX_QUEUE_BYTES + 1)
                    if len(data) > MAX_QUEUE_BYTES:
                        raise ValueError("queue too large")
            decoded = data.decode("utf-8-sig")
            queue = make_queue(summarize(decoded.splitlines())) if self.server.queue_from_log else json.loads(decoded)
            if self.server.queue_from_log:
                queue["partial_history"] = start > 0
            if self.server.comparison_dir is not None:
                try:
                    queue = attach_available(queue, load_directory(self.server.comparison_dir))
                except (OSError, ValueError, TypeError, UnicodeError):
                    queue["comparison_error"] = True
            lifecycle_path = self.server.log_path or (self.server.queue_path if self.server.queue_from_log else None)
            lifecycle = None
            events = None
            if lifecycle_path is not None:
                try:
                    recent = read_recent_events(lifecycle_path, limit=2000)
                    lifecycle = latest_lifecycle(recent)
                    if self.server.log_path is not None:
                        events = recent[-MAX_LOG_LINES:]
                except (OSError, ValueError):
                    if self.server.log_path is not None:
                        events = ["Журнал недоступен"]
            state = None
            if lifecycle is not None and self.server.observer_pid is None:
                if lifecycle["stage"] == "stopped":
                    state = "В журнале отмечена остановка; текущее состояние не подтверждено."
                elif lifecycle["identity"] is None:
                    state = "У записи нет идентификатора запуска; состояние не подтверждено."
                else:
                    state = inspect_observer(lifecycle["pid"], expected_identity=lifecycle["identity"])
            elif self.server.observer_pid is not None:
                identity = lifecycle["identity"] if lifecycle and lifecycle["pid"] == self.server.observer_pid else None
                state = inspect_observer(self.server.observer_pid, expected_identity=identity)
            if lifecycle is not None:
                state = (state or "Состояние процесса не подтверждено.") + " Последняя служебная запись: " + lifecycle["timestamp"] + ". " + lifecycle_freshness(lifecycle)
                skipped = lifecycle.get('skipped_capacity')
                if skipped is not None:
                    state += (' Пропущено из-за заполнения кэша с запуска: запросов %d, ответов %d.' %
                              (skipped['queries'], skipped['dns_replies']))
            inventory_summary = None
            inventory_full = None
            overlap_review = None
            dns_comparison = None
            dns_answers = None
            if self.server.inventory_path is not None:
                try:
                    inventory_summary = read_inventory_summary(self.server.inventory_path)
                except (OSError, ValueError, UnicodeError, TypeError):
                    inventory_summary = False
            if self.server.inventory_full_path is not None:
                try:
                    inventory_full = read_inventory_full(self.server.inventory_full_path)
                except (OSError, ValueError, UnicodeError, TypeError):
                    inventory_full = False
            if inventory_full and search:
                try:
                    overlap_review = review_groups(inventory_full['groups'], [search])['candidates'][0]
                except ValueError:
                    pass  # Search terms and excluded .ru names remain searchable.
            if self.server.dns_result_path is not None:
                try:
                    dns_comparison = read_dns_comparison(self.server.dns_result_path)
                except (OSError, ValueError, UnicodeError, TypeError):
                    dns_comparison = False
            if self.server.dns_answers_path is not None:
                try:
                    dns_answers = read_dns_answers(self.server.dns_answers_path)
                except (OSError, ValueError, UnicodeError, TypeError):
                    dns_answers = False
            page = render(queue, live=True, recent_events=events, process_status=state, search=search,
                          refresh_seconds=self.server.refresh_seconds, inventory_summary=inventory_summary,
                          inventory_full=inventory_full, overlap_review=overlap_review, dns_comparison=dns_comparison,
                          dns_answers=dns_answers)
        except (OSError, ValueError, TypeError, UnicodeError):
            return self.reply(503, "Не удалось прочитать очередь. Проверьте локальный файл.")
        self.reply(200, page)

    def do_POST(self):
        self.reply(405, "Read only")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("queue", type=Path)
    parser.add_argument("--port", type=int, default=0, help="localhost port, or 0 for automatic")
    parser.add_argument("--log", type=Path, help="optional local observer log (contains private domains)")
    parser.add_argument("--from-log", action="store_true", help="treat queue input as observer log and derive a fresh review queue")
    parser.add_argument("--pid", type=int, help="optional local observer PID; process presence is not proof of activity")
    parser.add_argument("--refresh", type=int, default=0, help="optional browser refresh in seconds (30 to 300)")
    parser.add_argument("--comparison-dir", type=Path, help="optional private directory with saved comparison files")
    inventory = parser.add_mutually_exclusive_group()
    inventory.add_argument("--inventory-summary", type=Path, help="optional saved read-only router summary")
    inventory.add_argument("--inventory-full", type=Path, help="optional private full router snapshot")
    parser.add_argument("--dns-result", type=Path, help="optional saved DNS interface comparison")
    parser.add_argument("--dns-answers", type=Path, help="optional saved DNS answer comparison")
    args = parser.parse_args()
    if not 0 <= args.port <= 65535:
        parser.error("invalid port")
    if args.pid is not None and not 1 <= args.pid <= 4194304:
        parser.error("invalid observer PID")
    if args.refresh != 0 and not 30 <= args.refresh <= 300:
        parser.error("refresh must be 0 or between 30 and 300 seconds")
    server = Dashboard(args.queue, args.port, args.log, args.pid, args.from_log, args.refresh, args.comparison_dir, args.inventory_summary, args.inventory_full, args.dns_result, args.dns_answers)
    print("Read-only local dashboard: http://127.0.0.1:%d/" % server.server_port, flush=True)
    print("Login: viewer", flush=True)
    print("Session password: " + server.password, flush=True)
    print("Only use on a trusted computer. Stop with Ctrl+C.", flush=True)
    try:
        server.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()

"""Read-only local preview of a saved queue, with no scanner controls."""
import argparse
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path

from static_report import render

MAX_QUEUE_BYTES = 5 * 1024 * 1024


class Dashboard(HTTPServer):
    def __init__(self, queue_path, port=0):
        self.queue_path = Path(queue_path)
        super().__init__(("127.0.0.1", port), Handler)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        # Paths and headers can contain private data; do not log requests.
        pass

    def reply(self, status, body):
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'")
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(data)
        self.close_connection = True

    def valid_host(self):
        hosts = self.headers.get_all("Host", [])
        return hosts == ["127.0.0.1:" + str(self.server.server_port)]

    def do_GET(self):
        if not self.valid_host():
            return self.reply(400, "Invalid host")
        if self.path != "/":
            return self.reply(404, "Not found")
        try:
            with self.server.queue_path.open("rb") as source:
                data = source.read(MAX_QUEUE_BYTES + 1)
            if len(data) > MAX_QUEUE_BYTES:
                raise ValueError("queue too large")
            queue = json.loads(data.decode("utf-8-sig"))
            page = render(queue, live=True)
        except (OSError, ValueError, TypeError, UnicodeError):
            return self.reply(503, "Не удалось прочитать очередь. Проверьте локальный файл.")
        self.reply(200, page)

    def do_POST(self):
        self.reply(405, "Read only")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("queue", type=Path)
    parser.add_argument("--port", type=int, default=0, help="localhost port, or 0 for automatic")
    args = parser.parse_args()
    if not 0 <= args.port <= 65535:
        parser.error("invalid port")
    server = Dashboard(args.queue, args.port)
    print("Read-only local dashboard: http://127.0.0.1:%d/" % server.server_port, flush=True)
    print("No authentication: only use on a trusted computer. Stop with Ctrl+C.", flush=True)
    try:
        server.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()

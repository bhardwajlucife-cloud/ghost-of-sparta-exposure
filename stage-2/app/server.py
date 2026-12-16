"""The HTTP server: a threaded stdlib server over `Api`.

`PORT` says where to listen and `DATA_DIR` where the state lives; both have
defaults so the image starts with nothing but `-e PORT=<port>`.
"""
from __future__ import annotations

import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from .api import Api, Html
from .store import Store

MAX_BODY = 8 * 1024 * 1024


class Handler(BaseHTTPRequestHandler):
    """One request, answered by the `Api` the server holds."""

    protocol_version = "HTTP/1.1"
    server_version = "exposure/1"
    sys_version = ""

    def log_message(self, fmt, *args):  # noqa: A003 - the base class's name
        """Quiet: the harness reads stdout, and a log line per request is noise."""

    def _answer(self, method: str) -> None:
        parts = urlsplit(self.path)
        length = self.headers.get("Content-Length")
        try:
            size = int(length) if length else 0
        except ValueError:
            size = 0
        if size < 0 or size > MAX_BODY:
            self._send(413, {"error": {"code": "validation_failed",
                                       "message": "the body is too large"}})
            return
        body = self.rfile.read(size) if size else b""
        status, payload = self.server.api.handle(
            method, parts.path, parse_qs(parts.query, keep_blank_values=True),
            self.headers, body)
        self._send(status, payload)

    def _send(self, status: int, payload) -> None:
        if payload is None:
            body, kind = b"", None
        elif isinstance(payload, Html):
            body, kind = payload.text.encode("utf-8"), "text/html; charset=utf-8"
        else:
            body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
            kind = "application/json"
        self.send_response(status)
        if body:
            self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)

    def do_GET(self):  # noqa: N802 - the base class's name
        """GET."""
        self._answer("GET")

    def do_POST(self):  # noqa: N802
        """POST."""
        self._answer("POST")

    def do_PUT(self):  # noqa: N802
        """PUT: no route takes one, but the envelope is the same."""
        self._answer("PUT")

    def do_DELETE(self):  # noqa: N802
        """DELETE."""
        self._answer("DELETE")

    def do_PATCH(self):  # noqa: N802
        """PATCH."""
        self._answer("PATCH")


class Server(ThreadingHTTPServer):
    """A threaded server holding the store and the API."""

    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 128

    def __init__(self, address, store: Store):
        self.store = store
        self.api = Api(store)
        super().__init__(address, Handler)


def main() -> int:
    """Start the service and serve until killed."""
    port = int(os.environ.get("PORT", "8080"))
    folder = os.environ.get("DATA_DIR", "/data")
    store = Store(folder)
    server = Server(("0.0.0.0", port), store)
    print(f"exposure listening on {port}, state in {folder}", flush=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        thread.join()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())

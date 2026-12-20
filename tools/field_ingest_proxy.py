#!/usr/bin/env python3
"""Temporary authenticated public ingestion gate for AirWave field GPS tests.

It intentionally exposes only POST /api/location and forwards it to the local
AirWave service. All reads and other paths are rejected so the public tunnel
cannot be used to browse location history.
"""

from __future__ import annotations

import base64
import hmac
import http.client
import json
import os
import ssl
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

UPSTREAM_HOST = os.environ.get("FIELD_UPSTREAM_HOST", "127.0.0.1")
UPSTREAM_PORT = int(os.environ.get("FIELD_UPSTREAM_PORT", "8000"))
LISTEN_HOST = os.environ.get("FIELD_LISTEN_HOST", "127.0.0.1")
LISTEN_PORT = int(os.environ.get("FIELD_LISTEN_PORT", "18080"))
TOKEN = os.environ.get("FIELD_INGEST_TOKEN", "")
BASIC_USER = os.environ.get("FIELD_BASIC_USER", "")
BASIC_PASSWORD = os.environ.get("FIELD_BASIC_PASSWORD", "")
TLS_CERT_FILE = os.environ.get("FIELD_TLS_CERT_FILE", "")
TLS_KEY_FILE = os.environ.get("FIELD_TLS_KEY_FILE", "")
MAX_BODY = 2 * 1024 * 1024

HOP_BY_HOP = {
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailers",
    "transfer-encoding",
    "upgrade",
    "host",
    "content-length",
}


class Handler(BaseHTTPRequestHandler):
    server_version = "AirWaveFieldIngest/0.7.0"

    def log_message(self, fmt: str, *args) -> None:
        # Never include the query string: it may contain the access token.
        path = getattr(self, "path", "-")
        path = str(path).split("?", 1)[0]
        command = getattr(self, "command", "-")
        print(f"{self.address_string()} {command} {path} {fmt % args}", flush=True)

    def _send_json(
        self, status: int, payload: dict, extra_headers: dict | None = None
    ) -> None:
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        for key, value in (extra_headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def _basic_authorized(self) -> bool:
        if not BASIC_USER or not BASIC_PASSWORD:
            return False

        header = self.headers.get("Authorization", "")
        if not header.lower().startswith("basic "):
            return False

        try:
            decoded = base64.b64decode(header[6:].strip(), validate=True).decode("utf-8")
            username, password = decoded.split(":", 1)
        except (ValueError, UnicodeDecodeError):
            return False

        user_ok = hmac.compare_digest(username, BASIC_USER)
        password_ok = hmac.compare_digest(password, BASIC_PASSWORD)
        return user_ok and password_ok

    def _token_authorized(self) -> bool:
        if not TOKEN:
            return False
        parsed = urlparse(self.path)
        query = parse_qs(parsed.query)
        provided = ""

        auth = self.headers.get("Authorization", "")
        if auth.lower().startswith("bearer "):
            provided = auth[7:].strip()
        elif "x-location-token" in self.headers:
            provided = self.headers.get("x-location-token", "").strip()
        elif query.get("key"):
            provided = query["key"][0].strip()
        elif query.get("token"):
            provided = query["token"][0].strip()

        return hmac.compare_digest(provided, TOKEN)

    def _authorized(self) -> bool:
        return self._basic_authorized() or self._token_authorized()

    def do_GET(self) -> None:  # noqa: N802
        self._send_json(404, {"detail": "not found"})

    def do_POST(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        if parsed.path != "/api/location":
            self._send_json(404, {"detail": "not found"})
            return

        if not self._authorized():
            self._send_json(
                401,
                {"detail": "authentication required"},
                {"WWW-Authenticate": 'Basic realm="AirWave Field Ingest"'},
            )
            return

        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._send_json(400, {"detail": "invalid content length"})
            return

        if length < 0 or length > MAX_BODY:
            self._send_json(413, {"detail": "payload too large"})
            return

        body = self.rfile.read(length) if length else b""
        headers = {
            k: v for k, v in self.headers.items() if k.lower() not in HOP_BY_HOP
        }

        try:
            upstream = http.client.HTTPConnection(
                UPSTREAM_HOST, UPSTREAM_PORT, timeout=12
            )
            upstream.request(
                "POST",
                "/api/location",
                body=body,
                headers=headers,
            )
            resp = upstream.getresponse()
            data = resp.read()
            response_headers = []
            for key, value in resp.getheaders():
                if key.lower() not in HOP_BY_HOP:
                    response_headers.append((key, value))

            self.send_response(resp.status)
            for key, value in response_headers:
                self.send_header(key, value)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            upstream.close()
        except Exception as exc:  # pragma: no cover - runtime network path
            self._send_json(502, {"detail": "upstream unavailable", "error": str(exc)})


def main() -> None:
    if not TOKEN:
        raise SystemExit("FIELD_INGEST_TOKEN is required")
    if bool(TLS_CERT_FILE) != bool(TLS_KEY_FILE):
        raise SystemExit("FIELD_TLS_CERT_FILE and FIELD_TLS_KEY_FILE must be set together")

    server = ThreadingHTTPServer((LISTEN_HOST, LISTEN_PORT), Handler)
    scheme = "http"
    if TLS_CERT_FILE and TLS_KEY_FILE:
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(certfile=TLS_CERT_FILE, keyfile=TLS_KEY_FILE)
        server.socket = tls.wrap_socket(server.socket, server_side=True)
        scheme = "https"
    print(f"field ingest proxy listening on {scheme}://{LISTEN_HOST}:{LISTEN_PORT}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()

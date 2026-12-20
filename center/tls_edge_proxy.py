"""FTW 实验室中心公网定位入口的最小 TLS 终止代理。

公网 TLS 边缘只暴露手机上报、通用轨迹页和 Pi edge agent 必需接口；
观测页、节点查询、扫描查询等管理接口仍不直接暴露。edge 接口由中心校验 token。
"""

from __future__ import annotations

import http.client
import os
import socket
import ssl
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = Path(os.environ.get("AIRWAVE_CENTER_DATA", BASE_DIR / "center_data"))
TLS_DIR = DATA_DIR / "tls"

LISTEN_HOST = os.environ.get("AIRWAVE_TLS_EDGE_HOST", "0.0.0.0")
LISTEN_PORT = int(os.environ.get("AIRWAVE_TLS_EDGE_PORT", "28080"))
UPSTREAM_HOST = os.environ.get("AIRWAVE_CENTER_UPSTREAM_HOST", "127.0.0.1")
UPSTREAM_PORT = int(os.environ.get("AIRWAVE_CENTER_UPSTREAM_PORT", "8010"))
CERT_FILE = Path(os.environ.get("AIRWAVE_TLS_CERT", TLS_DIR / "ftp.hexagonfilm.cn.fullchain.pem"))
KEY_FILE = Path(os.environ.get("AIRWAVE_TLS_KEY", TLS_DIR / "ftp.hexagonfilm.cn.key"))
MAX_BODY_BYTES = int(os.environ.get("AIRWAVE_TLS_MAX_BODY", str(128 * 1024 * 1024)))
MQTT_WS_HOST = os.environ.get("AIRWAVE_MQTT_WS_HOST", "127.0.0.1")
MQTT_WS_PORT = int(os.environ.get("AIRWAVE_MQTT_WS_PORT", "8083"))
MQTT_WS_PATH = "/mqtt"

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


class LocationProxyHandler(BaseHTTPRequestHandler):
    server_version = "AirWaveTLSEdge/0.7.1"
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt: str, *args) -> None:
        # 不记录 query string，避免把 token 写进日志。
        sys.stdout.write(
            "%s - - [%s] %s\n"
            % (self.client_address[0], self.log_date_time_string(), fmt % args)
        )

    def _send_simple(self, status: int, message: str) -> None:
        body = message.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def _is_websocket_upgrade(self) -> bool:
        connection = self.headers.get("Connection", "").lower()
        upgrade = self.headers.get("Upgrade", "").lower()
        return upgrade == "websocket" and "upgrade" in connection

    def _proxy_mqtt_websocket(self) -> None:
        """Raw-relay OwnTracks' fixed /mqtt WebSocket upgrade to Mosquitto."""
        self.connection.settimeout(None)
        upstream = socket.create_connection((MQTT_WS_HOST, MQTT_WS_PORT), timeout=10)
        upstream.settimeout(None)
        try:
            request_lines = [f"{self.command} {self.path} {self.request_version}"]
            for key, value in self.headers.items():
                if key.lower() == "host":
                    continue
                request_lines.append(f"{key}: {value}")
            request_lines.append(f"Host: {MQTT_WS_HOST}:{MQTT_WS_PORT}")
            upstream.sendall(("\r\n".join(request_lines) + "\r\n\r\n").encode("iso-8859-1"))

            upstream_file = upstream.makefile("rb")
            status_line = upstream_file.readline()
            if not status_line:
                self._send_simple(502, "mqtt websocket upstream closed\n")
                return

            self.wfile.write(status_line)
            while True:
                line = upstream_file.readline()
                if not line:
                    break
                self.wfile.write(line)
                if line in (b"\r\n", b"\n"):
                    break
            self.wfile.flush()

            if b" 101 " not in status_line:
                self.close_connection = True
                return

            self.close_connection = True

            def client_to_broker() -> None:
                try:
                    while True:
                        data = self.rfile.read1(65536)
                        if not data:
                            break
                        upstream.sendall(data)
                except OSError:
                    pass
                finally:
                    try:
                        upstream.shutdown(socket.SHUT_WR)
                    except OSError:
                        pass

            def broker_to_client() -> None:
                try:
                    while True:
                        data = upstream_file.read1(65536)
                        if not data:
                            break
                        self.wfile.write(data)
                        self.wfile.flush()
                except (OSError, ConnectionError):
                    pass
                finally:
                    try:
                        self.wfile.flush()
                    except OSError:
                        pass

            t_c2u = threading.Thread(target=client_to_broker, daemon=True)
            t_u2c = threading.Thread(target=broker_to_client, daemon=True)
            t_c2u.start()
            t_u2c.start()
            t_c2u.join()
            try:
                self.connection.shutdown(socket.SHUT_WR)
            except OSError:
                pass
            t_u2c.join(timeout=5)
        except (OSError, ConnectionError) as exc:
            self.log_error("mqtt websocket proxy error: %s", exc)
        finally:
            try:
                upstream.close()
            except OSError:
                pass

    def _handle(self) -> None:
        path = self.path.split("?", 1)[0]
        if self.command == "GET" and path == MQTT_WS_PATH and self._is_websocket_upgrade():
            self._proxy_mqtt_websocket()
            return

        allowed_post = {
            "/api/location",
            "/api/edge/status",
            "/api/edge/gps/batch",
            "/api/edge/scans",
        }
        allowed_get = {
            "/track",
            "/api/health",
            "/api/location",
        }
        allowed = (
            (self.command == "POST" and path in allowed_post)
            or (self.command == "GET" and path in allowed_get)
        )
        if not allowed:
            self._send_simple(404, "not found\n")
            return

        body = b""
        if self.command == "POST":
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                self._send_simple(400, "invalid content-length\n")
                return
            if length < 0 or length > MAX_BODY_BYTES:
                self._send_simple(413, "payload too large\n")
                return
            body = self.rfile.read(length) if length else b""

        headers = {}
        for key, value in self.headers.items():
            if key.lower() not in HOP_BY_HOP:
                headers[key] = value
        headers["Host"] = f"{UPSTREAM_HOST}:{UPSTREAM_PORT}"
        headers["X-Forwarded-Proto"] = "https"
        headers["X-Forwarded-For"] = self.client_address[0]

        try:
            conn = http.client.HTTPConnection(UPSTREAM_HOST, UPSTREAM_PORT, timeout=30)
            conn.request(self.command, self.path, body=body, headers=headers)
            resp = conn.getresponse()
            resp_body = resp.read()
            resp_headers = []
            for key, value in resp.getheaders():
                if key.lower() in HOP_BY_HOP or key.lower() == "content-encoding":
                    continue
                resp_headers.append((key, value))

            self.send_response(resp.status, resp.reason)
            has_length = any(k.lower() == "content-length" for k, _ in resp_headers)
            if not has_length:
                resp_headers.append(("Content-Length", str(len(resp_body))))
            for key, value in resp_headers:
                self.send_header(key, value)
            self.send_header("Connection", "close")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(resp_body)
            conn.close()
        except (OSError, http.client.HTTPException) as exc:
            self.log_error("upstream error: %s", exc)
            self._send_simple(502, "center unavailable\n")

    do_POST = _handle
    do_GET = _handle

    def do_PUT(self) -> None:
        self._send_simple(404, "not found\n")

    def do_DELETE(self) -> None:
        self._send_simple(404, "not found\n")


def main() -> None:
    if not CERT_FILE.is_file() or not KEY_FILE.is_file():
        raise SystemExit(f"TLS certificate/key missing: {CERT_FILE} / {KEY_FILE}")

    httpd = ThreadingHTTPServer((LISTEN_HOST, LISTEN_PORT), LocationProxyHandler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certfile=str(CERT_FILE), keyfile=str(KEY_FILE))
    httpd.socket = context.wrap_socket(httpd.socket, server_side=True)
    print(
        f"AirWave TLS location edge listening on https://{LISTEN_HOST}:{LISTEN_PORT} "
        f"-> http://{UPSTREAM_HOST}:{UPSTREAM_PORT}",
        flush=True,
    )
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()


if __name__ == "__main__":
    main()

"""Verify OwnTracks-compatible MQTT-over-WSS endpoint and publish a status test."""

from __future__ import annotations

import argparse
import json
import ssl
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
AIRWAVE = ROOT.parent
VENDOR = AIRWAVE / "center" / "vendor"
if VENDOR.exists():
    sys.path.insert(0, str(VENDOR))

import paho.mqtt.client as mqtt  # noqa: E402

SETTINGS_PATH = AIRWAVE / "center" / "center_data" / "mqtt" / "mqtt.json"


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="ftp.hexagonfilm.cn")
    parser.add_argument("--port", type=int, default=28080)
    parser.add_argument("--path", default="/mqtt")
    parser.add_argument("--insecure", action="store_true")
    args = parser.parse_args()

    settings = json.loads(SETTINGS_PATH.read_text(encoding="utf-8"))
    topic = (
        f"{settings['topic_prefix']}/{settings['default_user']}/"
        f"{settings['default_device']}/status"
    )
    result: dict = {}

    client = mqtt.Client(
        callback_api_version=mqtt.CallbackAPIVersion.VERSION2,
        client_id=f"airwave-wss-test-{int(time.time())}",
        transport="websockets",
    )
    client.ws_set_options(path=args.path)
    client.username_pw_set(settings["username"], settings["password"])
    client.tls_set(cert_reqs=ssl.CERT_REQUIRED)
    if args.insecure:
        client.tls_insecure_set(True)

    def on_connect(cli, userdata, flags, reason_code, properties=None):
        result["connect"] = str(reason_code)
        result["failure"] = getattr(reason_code, "is_failure", reason_code != 0)

    def on_publish(cli, userdata, mid, reason_code=None, properties=None):
        result["published"] = str(reason_code) if reason_code is not None else "ok"

    client.on_connect = on_connect
    client.on_publish = on_publish
    client.connect(args.host, args.port, 30)
    client.loop_start()

    deadline = time.time() + 10
    while time.time() < deadline and "connect" not in result:
        time.sleep(0.1)

    if not result.get("failure"):
        info = client.publish(
            topic,
            json.dumps({
                "_type": "status",
                "source": "airwave-wss-selftest",
                "tst": int(time.time()),
            }),
            qos=1,
        )
        info.wait_for_publish(5)
        time.sleep(1)

    client.disconnect()
    client.loop_stop()
    print(json.dumps({"target": f"wss://{args.host}:{args.port}{args.path}", **result}, ensure_ascii=False))
    if result.get("failure") or "published" not in result:
        raise SystemExit(1)


if __name__ == "__main__":
    main()

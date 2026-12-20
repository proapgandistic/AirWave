"""OwnTracks MQTT -> AirWave HTTP ingestion bridge.

The bridge deliberately reuses POST /api/location so dedupe, backfill marking,
GPS runtime selection and scan reconciliation stay identical for MQTT and HTTP.
Cloud-to-device cmd topics are never ingested.
"""

from __future__ import annotations

import base64
import json
import logging
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
VENDOR_DIR = BASE_DIR / "vendor"
if VENDOR_DIR.exists():
    sys.path.insert(0, str(VENDOR_DIR))

import paho.mqtt.client as mqtt  # noqa: E402

DATA_DIR = BASE_DIR / "center_data"
MQTT_SETTINGS = DATA_DIR / "mqtt" / "mqtt.json"
CENTER_CONFIG = DATA_DIR / "config.json"
FAILED_DIR = DATA_DIR / "mqtt_failed"
LOG_PATH = DATA_DIR / "mqtt_bridge.log"
CENTER_URL = "http://127.0.0.1:8010/api/location"

FAILED_DIR.mkdir(parents=True, exist_ok=True)
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s",
    handlers=[logging.FileHandler(LOG_PATH, encoding="utf-8"), logging.StreamHandler()],
)
log = logging.getLogger("airwave-mqtt-bridge")

FORBIDDEN_SUFFIXES = {"cmd", "_selftest"}
MESSAGE_COUNT = 0


def load_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def basic_auth_header(username: str, password: str) -> str:
    token = base64.b64encode(f"{username}:{password}".encode("utf-8")).decode("ascii")
    return f"Basic {token}"


def split_topic(topic: str, prefix: str) -> tuple[str, str, str]:
    parts = topic.split("/")
    prefix_parts = prefix.strip("/").split("/")
    if parts[: len(prefix_parts)] != prefix_parts:
        return "", "", ""
    rest = parts[len(prefix_parts):]
    if len(rest) < 2:
        return "", "", ""
    user, device = rest[0], rest[1]
    suffix = "/".join(rest[2:])
    return user, device, suffix


def post_to_center(topic: str, user: str, device: str, payload: bytes) -> None:
    try:
        data = json.loads(payload.decode("utf-8")) if payload else {}
    except (UnicodeDecodeError, json.JSONDecodeError):
        data = {"_type": "raw", "topic": topic, "raw_text": payload.decode("utf-8", "replace")}

    if isinstance(data, dict):
        data.setdefault("topic", topic)
    body = json.dumps(data, ensure_ascii=False).encode("utf-8")

    center_cfg = load_json(CENTER_CONFIG)
    headers = {
        "Content-Type": "application/json",
        "Authorization": basic_auth_header(
            str(center_cfg.get("basic_user", "user")),
            str(center_cfg.get("basic_password", "")),
        ),
        "X-Limit-U": user,
        "X-Limit-D": device,
        "X-AirWave-Ingress": "mqtt",
    }
    request = urllib.request.Request(CENTER_URL, data=body, headers=headers, method="POST")
    last_error = ""
    for attempt in range(3):
        try:
            with urllib.request.urlopen(request, timeout=30) as response:
                response.read()
                if 200 <= response.status < 300:
                    return
                last_error = f"HTTP {response.status}"
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", "replace")[:500]
            last_error = f"HTTP {exc.code}: {detail}"
            # 4xx is a malformed/permanent rejection; retrying the same bytes will not help.
            if 400 <= exc.code < 500:
                break
        except Exception as exc:  # noqa: BLE001
            last_error = repr(exc)
        time.sleep(min(2 ** attempt, 5))

    failed_path = FAILED_DIR / f"{int(time.time() * 1000)}_{device[:8]}.json"
    failed_path.write_text(json.dumps({
        "topic": topic,
        "user": user,
        "device": device,
        "payload": payload.decode("utf-8", "replace"),
        "error": last_error,
    }, ensure_ascii=False, indent=2), encoding="utf-8")
    log.error("forward failed topic=%s error=%s dead_letter=%s", topic, last_error, failed_path)


def main() -> None:
    settings = load_json(MQTT_SETTINGS)
    prefix = str(settings.get("topic_prefix", "owntracks"))

    client = mqtt.Client(
        callback_api_version=mqtt.CallbackAPIVersion.VERSION2,
        client_id=f"airwave-mqtt-bridge-{int(time.time())}",
        clean_session=True,
    )
    client.username_pw_set(
        str(settings["bridge_username"]),
        str(settings["bridge_password"]),
    )

    def on_connect(cli, userdata, flags, reason_code, properties=None):
        if not getattr(reason_code, "is_failure", reason_code != 0):
            cli.subscribe(f"{prefix}/#", qos=1)
            log.info("connected and subscribed to %s/#", prefix)
        else:
            log.error("MQTT connect failed: %s", reason_code)

    def on_message(cli, userdata, message):
        global MESSAGE_COUNT
        user, device, suffix = split_topic(message.topic, prefix)
        if not user or not device:
            return
        first_suffix = suffix.split("/", 1)[0]
        if first_suffix in FORBIDDEN_SUFFIXES:
            return
        post_to_center(message.topic, user, device, message.payload)
        MESSAGE_COUNT += 1
        if MESSAGE_COUNT % 100 == 0:
            log.info("forwarded %s MQTT messages", MESSAGE_COUNT)

    client.on_connect = on_connect
    client.on_message = on_message
    host = str(settings.get("local_host", "127.0.0.1"))
    port = int(settings.get("local_port", 1883))
    log.info("connecting broker %s:%s", host, port)
    client.connect_async(host, port, keepalive=60)
    client.loop_forever(retry_first_connection=True)


if __name__ == "__main__":
    main()

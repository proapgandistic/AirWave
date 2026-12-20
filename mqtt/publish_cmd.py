"""Publish an OwnTracks MQTT command to the iPhone cmd topic.

Examples:
  py publish_cmd.py --action reportLocation
  py publish_cmd.py --action status
  py publish_cmd.py --action setConfiguration --set locatorInterval=15 --set locatorDisplacement=20
"""

from __future__ import annotations

import argparse
import json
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
ACTIONS = {
    "reportLocation", "reportSteps", "dump", "status", "waypoints",
    "clearWaypoints", "setConfiguration", "setWaypoints",
}


def parse_scalar(value: str):
    try:
        return json.loads(value)
    except json.JSONDecodeError:
        return value


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--action", required=True, choices=sorted(ACTIONS))
    parser.add_argument("--user")
    parser.add_argument("--device")
    parser.add_argument("--set", action="append", default=[], metavar="KEY=JSON_OR_TEXT")
    parser.add_argument("--configuration-file")
    parser.add_argument("--waypoints-file")
    args = parser.parse_args()

    settings = json.loads(SETTINGS_PATH.read_text(encoding="utf-8"))
    user = args.user or settings["default_user"]
    device = args.device or settings["default_device"]
    prefix = settings.get("topic_prefix", "owntracks")
    topic = f"{prefix}/{user}/{device}/cmd"

    command = {"_type": "cmd", "action": args.action}

    configuration: dict = {}
    if args.configuration_file:
        configuration = json.loads(Path(args.configuration_file).read_text(encoding="utf-8"))
    for item in args.set:
        if "=" not in item:
            raise SystemExit(f"invalid --set value: {item}")
        key, raw = item.split("=", 1)
        configuration[key] = parse_scalar(raw)
    if configuration:
        configuration.setdefault("_type", "configuration")
        command["configuration"] = configuration

    if args.waypoints_file:
        waypoints = json.loads(Path(args.waypoints_file).read_text(encoding="utf-8"))
        command["waypoints"] = waypoints

    payload = json.dumps(command, ensure_ascii=False)
    client = mqtt.Client(
        callback_api_version=mqtt.CallbackAPIVersion.VERSION2,
        client_id=f"airwave-cmd-{int(time.time())}",
    )
    client.username_pw_set(settings["bridge_username"], settings["bridge_password"])
    client.connect(settings["local_host"], int(settings["local_port"]), 30)
    client.loop_start()
    info = client.publish(topic, payload, qos=1, retain=False)
    info.wait_for_publish(10)
    client.disconnect()
    client.loop_stop()
    print(json.dumps({"topic": topic, "qos": 1, "payload": command}, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()

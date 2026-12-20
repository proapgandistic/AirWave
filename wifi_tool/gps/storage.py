"""GPS JSON/JSONL 持久化；文件格式与历史版本保持兼容。"""

from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Any, Dict

from .models import (
    LOCATION_FALLBACK_SEC,
    LOCATION_STALE_WARN_SEC,
    default_location,
    default_source_record,
)


class LocationStorage:
    def __init__(self, library_dir: Path | str):
        self.library_dir = Path(library_dir)
        self.library_dir.mkdir(parents=True, exist_ok=True)
        self.location_file = self.library_dir / "last_location.json"
        self.sources_file = self.library_dir / "location_sources.json"
        self.settings_file = self.library_dir / "location_settings.json"
        self.event_file = self.library_dir / "location_events.jsonl"

    def load_last_location(self) -> Dict[str, Any]:
        loc = default_location()
        try:
            if self.location_file.exists():
                saved = json.loads(self.location_file.read_text(encoding="utf-8"))
                if isinstance(saved, dict):
                    for k in loc:
                        if k in saved:
                            loc[k] = saved[k]
        except (OSError, json.JSONDecodeError):
            pass
        return loc

    def persist_last_location(self, loc: Dict[str, Any]) -> None:
        try:
            tmp = self.location_file.with_name(self.location_file.name + ".tmp")
            tmp.write_text(
                json.dumps(loc, ensure_ascii=False, indent=2), encoding="utf-8"
            )
            os.replace(tmp, self.location_file)
        except OSError:
            pass

    def append_event(self, event: Dict[str, Any]) -> None:
        """记录非高频定位来源的协议事件；Android 周期上报不写此日志。"""
        try:
            record = {"at": time.strftime("%Y-%m-%d %H:%M:%S"), **event}
            with self.event_file.open("a", encoding="utf-8") as f:
                f.write(json.dumps(record, ensure_ascii=False, default=str) + "\n")
        except OSError:
            pass

    def load_registry(self) -> Dict[str, Any]:
        reg = {
            "selection_mode": "priority",
            "fallback_sec": LOCATION_FALLBACK_SEC,
            "stale_warn_sec": LOCATION_STALE_WARN_SEC,
            "sources": {},
        }
        try:
            if self.sources_file.exists():
                saved = json.loads(self.sources_file.read_text(encoding="utf-8"))
                if isinstance(saved, dict):
                    for k in ("selection_mode", "fallback_sec", "stale_warn_sec"):
                        if k in saved:
                            reg[k] = saved[k]
                    sources = saved.get("sources")
                    if isinstance(sources, dict):
                        for key, rec in sources.items():
                            if isinstance(rec, dict):
                                item = default_source_record(key)
                                item.update({k: v for k, v in rec.items() if k in item})
                                reg["sources"][str(key)[:64]] = item
        except (OSError, json.JSONDecodeError):
            pass
        return reg

    def persist_registry(self, reg: Dict[str, Any]) -> None:
        try:
            tmp = self.sources_file.with_name(self.sources_file.name + ".tmp")
            tmp.write_text(
                json.dumps(reg, ensure_ascii=False, indent=2), encoding="utf-8"
            )
            os.replace(tmp, self.sources_file)
        except OSError:
            pass

    def load_settings(self) -> Dict[str, Any]:
        settings = {"http_ingest_enabled": True}
        try:
            if self.settings_file.exists():
                saved = json.loads(self.settings_file.read_text(encoding="utf-8"))
                if isinstance(saved, dict) and "http_ingest_enabled" in saved:
                    settings["http_ingest_enabled"] = bool(saved["http_ingest_enabled"])
        except (OSError, json.JSONDecodeError):
            pass
        return settings

    def save_settings(self, settings: Dict[str, Any]) -> Dict[str, Any]:
        current = self.load_settings()
        if "http_ingest_enabled" in settings:
            current["http_ingest_enabled"] = bool(settings["http_ingest_enabled"])
        tmp = self.settings_file.with_name(self.settings_file.name + ".tmp")
        tmp.write_text(
            json.dumps(current, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        os.replace(tmp, self.settings_file)
        return current

    def backfill_owntracks_events(self, reg: Dict[str, Any]) -> None:
        """首次升级多源状态时，从 JSONL 事件恢复 iPhone 最后在线/坐标。"""
        sources = reg.setdefault("sources", {})
        if isinstance(sources.get("owntracks"), dict) or not self.event_file.exists():
            return

        rec = default_source_record("owntracks")
        event_seen_ts = 0.0
        try:
            with self.event_file.open("r", encoding="utf-8") as f:
                for line in f:
                    try:
                        event = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if not isinstance(event, dict):
                        continue
                    if (
                        event.get("protocol") != "owntracks"
                        and event.get("source") != "owntracks"
                    ):
                        continue

                    at_text = str(event.get("at") or "")
                    try:
                        event_ts = time.mktime(
                            time.strptime(at_text, "%Y-%m-%d %H:%M:%S")
                        )
                    except (ValueError, OverflowError):
                        event_ts = 0.0
                    if event_ts:
                        event_seen_ts = max(event_seen_ts, event_ts)
                        rec["last_seen_ts"] = event_ts
                        rec["last_seen_at"] = at_text
                    if event.get("remote"):
                        rec["remote"] = str(event["remote"])
                    if event.get("msg_type"):
                        rec["last_msg_type"] = str(event["msg_type"])

                    if event.get("kind") == "location" and event.get("lat") is not None:
                        rec["lat"] = event.get("lat")
                        rec["lon"] = event.get("lon")
                        rec["accuracy"] = event.get("accuracy")
                        rec["ts"] = event.get("ts") or event_ts or time.time()
                        rec["updated_at"] = at_text
                        rec["received_at"] = at_text
                        rec["received_ts"] = event_ts or time.time()
                        rec["last_msg_type"] = "location"
                        rec["count"] = int(rec.get("count") or 0) + 1
        except OSError:
            return

        if rec.get("last_seen_ts") or rec.get("lat") is not None:
            sources["owntracks"] = rec
            self.persist_registry(reg)

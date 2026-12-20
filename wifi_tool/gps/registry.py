"""多来源注册、新鲜度判断、优先级/跌落选择和当前激活坐标。"""

from __future__ import annotations

import threading
import time
from typing import Any, Dict, Optional, Tuple

from .models import (
    LOCATION_BACKFILL_SEC,
    LOCATION_CLOCK_FUTURE_SKEW_SEC,
    LOCATION_FALLBACK_SEC,
    LOCATION_SOURCE_PRIORITY,
    LOCATION_STALE_WARN_SEC,
    default_location,
    default_source_record,
    source_display_label,
)
from .parsers import extract_identity
from .storage import LocationStorage


class SelectionConflict(Exception):
    """锁定来源尚不可用等选择模式冲突。"""


class LocationRegistry:
    def __init__(self, storage: LocationStorage, lock: Optional[threading.RLock] = None):
        self.storage = storage
        self.lock = lock or threading.RLock()
        self.latest_location: Dict[str, Any] = storage.load_last_location()
        self.registry: Dict[str, Any] = storage.load_registry()
        storage.backfill_owntracks_events(self.registry)
        self._seed_legacy_last_location()

    def _seed_legacy_last_location(self) -> None:
        if self.registry["sources"] or self.latest_location.get("lat") is None:
            return
        seed_source = str(self.latest_location.get("source") or "http")
        seed = default_source_record(seed_source)
        seed.update({k: self.latest_location.get(k) for k in seed if k in self.latest_location})
        seed["received_ts"] = self.latest_location.get("ts") or time.time()
        seed["received_at"] = self.latest_location.get("updated_at") or ""
        seed["last_seen_ts"] = seed["received_ts"]
        seed["last_seen_at"] = seed["received_at"]
        seed["last_msg_type"] = "location"
        seed["count"] = 1
        self.registry["sources"][seed_source] = seed
        self.storage.persist_registry(self.registry)

    @staticmethod
    def location_ts(rec: Dict[str, Any]) -> float:
        """定位新鲜度优先使用设备 GPS 采样时间，而不是服务端补传接收时间。"""
        for key in ("ts", "received_ts"):
            try:
                v = float(rec.get(key))
                if v > 0:
                    return v
            except (TypeError, ValueError):
                pass
        return 0.0

    @staticmethod
    def classify_timing(device_ts: float, received_ts: float) -> Dict[str, Any]:
        delay = received_ts - device_ts
        future_skew = delay < -LOCATION_CLOCK_FUTURE_SKEW_SEC
        return {
            "ingest_delay_sec": delay,
            "is_backfill": delay > LOCATION_BACKFILL_SEC,
            "clock_future_skew": future_skew,
        }

    def select_active(
        self, reg: Dict[str, Any], now: Optional[float] = None
    ) -> Tuple[Dict[str, Any], str, str]:
        """按来源优先级选坐标；高优先级超时后临时落到新鲜低优先级源。"""
        now = time.time() if now is None else now
        fallback_sec = float(reg.get("fallback_sec") or LOCATION_FALLBACK_SEC)
        sources = reg.get("sources") if isinstance(reg.get("sources"), dict) else {}
        located = [
            r
            for r in sources.values()
            if isinstance(r, dict) and r.get("lat") is not None and r.get("lon") is not None
        ]
        if not located:
            return default_location(), "", "no_location"

        def rank(rec: Dict[str, Any]):
            source = str(rec.get("source") or "http")
            return (
                int(LOCATION_SOURCE_PRIORITY.get(source, 0)),
                self.location_ts(rec),
            )

        def to_active(rec: Dict[str, Any]):
            active = default_location()
            for k in active:
                if k in rec:
                    active[k] = rec[k]
            return active

        mode = str(reg.get("selection_mode") or "priority")
        if mode.startswith("lock:"):
            locked_key = mode.split(":", 1)[1].strip()
            locked_rec = next(
                (r for r in located if str(r.get("source") or "") == locked_key),
                None,
            )
            if locked_rec is not None:
                return to_active(locked_rec), locked_key, "locked"

        preferred = max(located, key=rank)
        fresh = [r for r in located if now - self.location_ts(r) <= fallback_sec]
        if fresh:
            chosen = max(fresh, key=rank)
            if (
                chosen.get("source") != preferred.get("source")
                and now - self.location_ts(preferred) > fallback_sec
            ):
                reason = "fresh_fallback"
            else:
                reason = "priority"
        else:
            chosen = max(located, key=rank)
            reason = "stale_last_known"

        return to_active(chosen), str(chosen.get("source") or ""), reason

    def refresh(self, persist: bool = False):
        """按优先级重新选择当前坐标；扫描落库前调用，避免最后一次 POST 覆盖结果。"""
        with self.lock:
            active, active_source, reason = self.select_active(self.registry)
            self.latest_location.clear()
            self.latest_location.update(active)
            if persist and active.get("lat") is not None:
                self.storage.persist_last_location(self.latest_location)
            return dict(self.latest_location), active_source, reason

    def record_presence(
        self,
        source: str,
        client_ip: str = "",
        data: Any = None,
        msg_type: str = "",
    ) -> None:
        source = str(source or "http")[:32]
        ids = extract_identity(data)
        with self.lock:
            reg = self.registry
            rec = reg["sources"].get(source)
            if not isinstance(rec, dict):
                rec = default_source_record(source)
                reg["sources"][source] = rec
            now = time.time()
            rec["last_seen_ts"] = now
            rec["last_seen_at"] = time.strftime("%Y-%m-%d %H:%M:%S")
            if client_ip:
                rec["remote"] = client_ip
            if msg_type:
                rec["last_msg_type"] = str(msg_type)[:40]
            for k, v in ids.items():
                if v and not rec.get(k):
                    rec[k] = v
            self.storage.persist_registry(reg)

    def record_location(
        self,
        loc: Dict[str, Any],
        client_ip: str = "",
        data: Any = None,
        timing: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        source = str(loc.get("source") or "http")[:32]
        ids = extract_identity(data)
        now = time.time()
        device_ts = float(loc.get("ts") or now)
        timing = timing or self.classify_timing(device_ts, now)
        updated_at = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(now))
        with self.lock:
            reg = self.registry
            rec = reg["sources"].get(source)
            if not isinstance(rec, dict):
                rec = default_source_record(source)
                reg["sources"][source] = rec

            previous_ts = None
            try:
                previous_ts = float(rec.get("ts")) if rec.get("ts") is not None else None
            except (TypeError, ValueError):
                previous_ts = None

            # 断网队列可能在恢复后按旧时间到达；已有更新样本时，不用旧点覆盖当前状态。
            older_than_current = (
                rec.get("lat") is not None
                and previous_ts is not None
                and device_ts + 0.001 < previous_ts
            )

            rec["last_seen_ts"] = now
            rec["last_seen_at"] = updated_at
            rec["last_msg_type"] = "location"
            rec["count"] = int(rec.get("count") or 0) + 1
            if timing.get("is_backfill"):
                rec["backfill_count"] = int(rec.get("backfill_count") or 0) + 1
            if client_ip:
                rec["remote"] = client_ip
            for k, v in ids.items():
                if v:
                    rec[k] = v

            applied = not older_than_current
            if applied:
                rec["lat"] = round(float(loc["lat"]), 8)
                rec["lon"] = round(float(loc["lon"]), 8)
                rec["alt"] = (
                    None if loc.get("alt") is None else round(float(loc["alt"]), 2)
                )
                rec["accuracy"] = (
                    None
                    if loc.get("accuracy") is None
                    else round(float(loc["accuracy"]), 2)
                )
                rec["ts"] = device_ts
                rec["updated_at"] = updated_at
                rec["received_ts"] = now
                rec["received_at"] = updated_at
                rec["last_trigger"] = str(loc.get("trigger") or "")[:16]
                rec["is_backfill"] = bool(timing.get("is_backfill"))
                rec["ingest_delay_sec"] = timing.get("ingest_delay_sec")
                if loc.get("monitoring_mode") is not None:
                    rec["monitoring_mode"] = loc.get("monitoring_mode")

            active, active_source, reason = self.select_active(reg, now)
            self.latest_location.clear()
            self.latest_location.update(active)
            self.storage.persist_registry(reg)
            self.storage.persist_last_location(self.latest_location)
            return {
                "active": dict(self.latest_location),
                "active_source": active_source,
                "selection_reason": reason,
                "applied": applied,
                "superseded": older_than_current,
                "device_ts": device_ts,
                "received_ts": now,
                **timing,
            }

    def set_selection_mode(self, mode: str) -> Dict[str, Any]:
        with self.lock:
            if mode.startswith("lock:"):
                locked_key = mode.split(":", 1)[1]
                rec = self.registry.get("sources", {}).get(locked_key)
                if not isinstance(rec, dict) or rec.get("lat") is None:
                    raise SelectionConflict("该来源还没有有效坐标，暂不能锁定")
            self.registry["selection_mode"] = mode
            self.storage.persist_registry(self.registry)
        return self.snapshot()

    def snapshot(self) -> Dict[str, Any]:
        expected_sources = ("owntracks", "gpslogger")
        with self.lock:
            now = time.time()
            active, active_source, reason = self.select_active(self.registry, now)
            self.latest_location.clear()
            self.latest_location.update(active)

            keys = list(self.registry.get("sources", {}).keys())
            for key in expected_sources:
                if key not in keys:
                    keys.append(key)

            views = []
            for key in keys:
                rec = self.registry.get("sources", {}).get(key)
                if not isinstance(rec, dict):
                    rec = default_source_record(key)
                source = str(rec.get("source") or key)
                loc_age = (
                    now - self.location_ts(rec) if rec.get("lat") is not None else None
                )
                seen_ts = rec.get("last_seen_ts")
                try:
                    seen_age = now - float(seen_ts) if seen_ts else None
                except (TypeError, ValueError):
                    seen_age = None

                if rec.get("lat") is not None and source == active_source:
                    if loc_age is not None and loc_age <= LOCATION_STALE_WARN_SEC:
                        status, status_text = "active_live", "采用中 · 实时"
                    elif loc_age is not None and loc_age <= LOCATION_FALLBACK_SEC:
                        status, status_text = "active_holding", "采用中 · 保持位置"
                    else:
                        status, status_text = "active_stale", "采用最后已知 · 已超时"
                elif (
                    rec.get("lat") is not None
                    and loc_age is not None
                    and loc_age <= LOCATION_FALLBACK_SEC
                ):
                    status, status_text = "standby", "已收到 · 优先级待命"
                elif rec.get("lat") is not None:
                    status, status_text = "stale", "坐标超时"
                elif seen_age is not None and seen_age <= LOCATION_FALLBACK_SEC:
                    status, status_text = "waiting_location", "App 在线 · 等待坐标"
                elif seen_age is not None:
                    status, status_text = "offline", "长时间无消息"
                else:
                    status, status_text = "never", "未收到上报"

                views.append(
                    {
                        "key": source,
                        "label": source_display_label(
                            source, str(rec.get("platform") or "")
                        ),
                        "platform": rec.get("platform") or "",
                        "active": source == active_source and rec.get("lat") is not None,
                        "status": status,
                        "status_text": status_text,
                        "lat": rec.get("lat"),
                        "lon": rec.get("lon"),
                        "alt": rec.get("alt"),
                        "accuracy": rec.get("accuracy"),
                        "ts": rec.get("ts"),
                        "updated_at": rec.get("updated_at") or "",
                        "received_ts": rec.get("received_ts"),
                        "received_at": rec.get("received_at") or "",
                        "last_seen_at": rec.get("last_seen_at") or "",
                        "is_backfill": bool(rec.get("is_backfill")),
                        "ingest_delay_sec": rec.get("ingest_delay_sec"),
                        "backfill_count": int(rec.get("backfill_count") or 0),
                        "age_sec": None if loc_age is None else int(max(0, loc_age)),
                        "seen_age_sec": (
                            None if seen_age is None else int(max(0, seen_age))
                        ),
                        "remote": rec.get("remote") or "",
                        "device_id": rec.get("device_id") or "",
                        "tracker_id": rec.get("tracker_id") or "",
                        "count": int(rec.get("count") or 0),
                        "last_msg_type": rec.get("last_msg_type") or "",
                        "last_trigger": rec.get("last_trigger") or "",
                        "monitoring_mode": rec.get("monitoring_mode") or "",
                        "priority": int(LOCATION_SOURCE_PRIORITY.get(source, 0)),
                    }
                )

            views.sort(
                key=lambda x: (x["priority"], x.get("received_at") or ""), reverse=True
            )
            return {
                "active": dict(self.latest_location),
                "active_source": active_source,
                "selection_reason": reason,
                "selection_mode": self.registry.get("selection_mode", "priority"),
                "fallback_sec": int(
                    self.registry.get("fallback_sec") or LOCATION_FALLBACK_SEC
                ),
                "stale_warn_sec": int(
                    self.registry.get("stale_warn_sec") or LOCATION_STALE_WARN_SEC
                ),
                "priority_order": sorted(
                    LOCATION_SOURCE_PRIORITY.keys(),
                    key=lambda k: LOCATION_SOURCE_PRIORITY[k],
                    reverse=True,
                ),
                "sources": views,
                "server_time": now,
            }

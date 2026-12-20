"""供扫描、快照、状态接口和路由共用的 GPS 应用服务单例。"""

from __future__ import annotations

import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .parsers import extract_identity
from .registry import LocationRegistry, SelectionConflict
from .samples import SampleStore
from .storage import LocationStorage

_DEFAULT_LIBRARY_DIR = Path(__file__).resolve().parent.parent / "library"


class GPSRuntime:
    def __init__(
        self,
        library_dir: Path | str = _DEFAULT_LIBRARY_DIR,
        lock: Optional[threading.RLock] = None,
    ):
        self.storage = LocationStorage(library_dir)
        self.registry = LocationRegistry(self.storage, lock=lock)
        self.samples = SampleStore(library_dir, lock=self.registry.lock)
        self.legacy_import = self.samples.import_legacy_events(
            self.storage.event_file
        )

    @property
    def lock(self) -> threading.RLock:
        return self.registry.lock

    @property
    def latest_location(self) -> Dict[str, Any]:
        return self.registry.latest_location

    @property
    def location_registry(self) -> Dict[str, Any]:
        return self.registry.registry

    def refresh_active_location(self, persist: bool = False):
        return self.registry.refresh(persist=persist)

    def record_source_presence(
        self,
        source: str,
        client_ip: str = "",
        data: Any = None,
        msg_type: str = "",
    ) -> None:
        self.registry.record_presence(source, client_ip, data, msg_type)

    def ingest_location(
        self,
        loc: Dict[str, Any],
        client_ip: str = "",
        data: Any = None,
    ) -> Dict[str, Any]:
        """先写时序样本库并去重，再更新来源实时状态。"""
        identity = extract_identity(data)
        received_ts = time.time()
        device_ts = float(loc.get("ts") or received_ts)
        timing = LocationRegistry.classify_timing(device_ts, received_ts)

        sample = self.samples.insert_sample(
            loc=loc,
            received_ts=received_ts,
            device_ts=device_ts,
            identity=identity,
            remote=client_ip,
            is_backfill=bool(timing["is_backfill"]),
            ingest_delay_sec=timing["ingest_delay_sec"],
            raw_data=data,
        )

        if sample["duplicate"]:
            snapshot = self.registry.snapshot()
            return {
                "active": snapshot["active"],
                "active_source": snapshot["active_source"],
                "selection_reason": snapshot["selection_reason"],
                "applied": False,
                "duplicate": True,
                "superseded": False,
                "identity": identity,
                "sample": sample,
                **timing,
            }

        result = self.registry.record_location(
            loc, client_ip, data, timing=timing
        )
        result["duplicate"] = False
        result["identity"] = identity
        result["sample"] = sample
        return result

    def record_location_source(
        self,
        loc: Dict[str, Any],
        client_ip: str = "",
        data: Any = None,
    ) -> Tuple[Dict[str, Any], str, str]:
        result = self.ingest_location(loc, client_ip, data)
        return (
            result["active"],
            result["active_source"],
            result["selection_reason"],
        )

    def query_samples(
        self,
        *,
        start_ts: Optional[float] = None,
        end_ts: Optional[float] = None,
        source: str = "",
        limit: int = 500,
        order: str = "asc",
    ) -> List[Dict[str, Any]]:
        return self.samples.query(
            start_ts=start_ts,
            end_ts=end_ts,
            source=source,
            limit=limit,
            order=order,
        )

    def build_location_snapshot(self) -> Dict[str, Any]:
        return self.registry.snapshot()

    @property
    def center_cache_file(self) -> Path:
        return self.storage.library_dir / "center_location_cache.json"

    def read_center_location_cache(self) -> Dict[str, Any]:
        try:
            import json

            data = json.loads(self.center_cache_file.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {}
        except (OSError, ValueError):
            return {}

    def center_location_response(self, max_age_sec: float = 60.0) -> Optional[Dict[str, Any]]:
        """返回 edge agent 最近从 FTW 拉取的中心快照；过期或无坐标时返回 None。"""
        cache = self.read_center_location_cache()
        loc = cache.get("location")
        fetched_ts = cache.get("fetched_ts")
        if not isinstance(loc, dict) or loc.get("lat") is None:
            return None
        try:
            if fetched_ts is None or time.time() - float(fetched_ts) > max_age_sec:
                return None
        except (TypeError, ValueError):
            return None
        out = dict(loc)
        out["center_relay"] = True
        out["center_cache_fetched_ts"] = fetched_ts
        return out

    def effective_scan_location(self) -> Tuple[Dict[str, Any], str, str]:
        """扫描落库选点：本地边缘坐标与 FTW 中心最近坐标按设备 GPS 时间取新。

        中心缓存是读取副本，不是第二份权威库；FTW 不可达且本地有更新点时继续使用本地。
        """
        local, active_source, reason = self.refresh_active_location(persist=True)
        cache = self.read_center_location_cache()
        center = cache.get("location") if isinstance(cache, dict) else None
        if not isinstance(center, dict) or center.get("lat") is None:
            return local, active_source, reason

        try:
            local_ts = float(local.get("ts")) if local.get("ts") is not None else None
            center_ts = float(center.get("ts")) if center.get("ts") is not None else None
        except (TypeError, ValueError):
            return local, active_source, reason

        if center_ts is not None and (local_ts is None or center_ts > local_ts + 0.001):
            merged = dict(center)
            merged["center_relay"] = True
            merged["center_cache_fetched_ts"] = cache.get("fetched_ts")
            return merged, str(center.get("active_source") or center.get("source") or "center"), "center_newer_device_ts"
        return local, active_source, reason

    def append_location_event(self, event: Dict[str, Any]) -> None:
        self.storage.append_event(event)

    def set_selection_mode(self, mode: str) -> Dict[str, Any]:
        return self.registry.set_selection_mode(mode)


_runtime: Optional[GPSRuntime] = None


def configure(
    library_dir: Path | str = _DEFAULT_LIBRARY_DIR,
    lock: Optional[threading.RLock] = None,
) -> GPSRuntime:
    """初始化进程内唯一 GPS 状态；main.py 启动时用主 state_lock 绑定。"""
    global _runtime
    _runtime = GPSRuntime(library_dir=library_dir, lock=lock)
    return _runtime


def get_runtime() -> GPSRuntime:
    global _runtime
    if _runtime is None:
        _runtime = configure()
    return _runtime


def refresh_active_location(persist: bool = False):
    return get_runtime().refresh_active_location(persist=persist)


def record_source_presence(
    source: str, client_ip: str = "", data: Any = None, msg_type: str = ""
) -> None:
    get_runtime().record_source_presence(source, client_ip, data, msg_type)


def ingest_location(
    loc: Dict[str, Any], client_ip: str = "", data: Any = None
) -> Dict[str, Any]:
    return get_runtime().ingest_location(loc, client_ip, data)


def record_location_source(
    loc: Dict[str, Any], client_ip: str = "", data: Any = None
) -> Tuple[Dict[str, Any], str, str]:
    return get_runtime().record_location_source(loc, client_ip, data)


def query_samples(**kwargs: Any) -> List[Dict[str, Any]]:
    return get_runtime().query_samples(**kwargs)


def build_location_snapshot() -> Dict[str, Any]:
    return get_runtime().build_location_snapshot()


def center_location_response(max_age_sec: float = 60.0):
    return get_runtime().center_location_response(max_age_sec=max_age_sec)


def effective_scan_location():
    return get_runtime().effective_scan_location()


def append_location_event(event: Dict[str, Any]) -> None:
    get_runtime().append_location_event(event)


__all__ = [
    "GPSRuntime",
    "SelectionConflict",
    "configure",
    "get_runtime",
    "refresh_active_location",
    "record_source_presence",
    "ingest_location",
    "record_location_source",
    "query_samples",
    "build_location_snapshot",
    "center_location_response",
    "effective_scan_location",
    "append_location_event",
]

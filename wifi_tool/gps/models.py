"""GPS 模块的常量、默认数据结构和展示规则。"""

from __future__ import annotations

from typing import Any, Dict

from pydantic import BaseModel

LOCATION_FALLBACK_SEC = 900
LOCATION_STALE_WARN_SEC = 300
# 设备定位时间比服务端接收时间旧超过该阈值时，视为断网积压补传。
LOCATION_BACKFILL_SEC = LOCATION_FALLBACK_SEC
# 手机时钟相对服务端明显跑到未来时，只标记时钟异常，不按普通延迟处理。
LOCATION_CLOCK_FUTURE_SKEW_SEC = 300

# 现阶段接入组合收敛为 Pi + iPhone(OwnTracks)；其余历史来源仅保留解析兼容，
# 不参与优先级抢选（兜底优先级 0），也不在观测中心展示。
LOCATION_SOURCE_PRIORITY = {
    "owntracks": 100,
}

LOCATION_SOURCE_LABELS = {
    "owntracks": "OwnTracks",
}


class LocationModel(BaseModel):
    lat: float | None = None
    lon: float | None = None
    alt: float | None = None
    accuracy: float | None = None
    source: str = ""
    ts: float | None = None


def default_location() -> Dict[str, Any]:
    return {
        "lat": None,
        "lon": None,
        "alt": None,
        "accuracy": None,
        "source": "",
        "ts": None,
        "updated_at": "",
        "received_ts": None,
        "received_at": "",
        "is_backfill": False,
        "ingest_delay_sec": None,
    }


def default_source_record(source: str) -> Dict[str, Any]:
    loc = default_location()
    loc["source"] = str(source or "http")[:32]
    loc.update(
        {
            "received_ts": None,
            "received_at": "",
            "last_seen_ts": None,
            "last_seen_at": "",
            "last_msg_type": "",
            "last_trigger": "",
            "monitoring_mode": "",
            "remote": "",
            "device_id": "",
            "tracker_id": "",
            "platform": "",
            "count": 0,
            "backfill_count": 0,
            "duplicate_count": 0,
        }
    )
    return loc


def source_display_label(source: str, platform: str = "") -> str:
    base = LOCATION_SOURCE_LABELS.get(source, source or "未知来源")
    if platform == "iOS" or source == "owntracks":
        return "iPhone / " + base
    return base

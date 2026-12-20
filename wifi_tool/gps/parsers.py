"""手机定位协议解析：GPSLogger、OwnTracks、Overland/GeoJSON 和通用表单/JSON。"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, Optional

from fastapi import HTTPException


def extract_identity(data: Any) -> Dict[str, str]:
    out = {"device_id": "", "tracker_id": "", "platform": ""}
    if not isinstance(data, dict):
        return out
    topic = str(data.get("topic") or "")
    parts = [x for x in topic.split("/") if x]
    if topic.startswith("owntracks/") and len(parts) >= 3:
        out["device_id"] = parts[2]
    if not out["device_id"]:
        out["device_id"] = str(data.get("device") or data.get("device_id") or "")
    out["tracker_id"] = str(data.get("tid") or data.get("tracker_id") or "")
    explicit_platform = data.get("platform") or data.get("device_platform")
    if explicit_platform:
        out["platform"] = str(explicit_platform)[:32]
    elif isinstance(data.get("iOS"), dict):
        out["platform"] = "iOS"
    elif "android" in data or isinstance(data.get("Android"), dict):
        out["platform"] = "Android"
    return out


def loc_first(d: Any, keys: tuple):
    if not isinstance(d, dict):
        return None
    for k in keys:
        v = d.get(k)
        if v not in (None, ""):
            return v
    return None


def loc_timestamp(v: Any) -> Optional[float]:
    if v in (None, ""):
        return None
    if isinstance(v, (int, float)):
        ts = float(v)
        return ts / 1000.0 if ts > 1e12 else ts
    s = str(v).strip()
    try:
        ts = float(s)
        return ts / 1000.0 if ts > 1e12 else ts
    except ValueError:
        pass
    try:
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    except ValueError:
        return None


def _optional_number(v: Any):
    if v in (None, ""):
        return None
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def normalize_payloads(data: Any) -> list[Dict[str, Any]]:
    """解析单条或批量上报，按报文顺序返回全部有效坐标点。"""
    if isinstance(data, list):
        items = [x for x in data if isinstance(x, dict)]
    elif isinstance(data, dict):
        items = []
        for key in ("locations", "data", "items"):
            arr = data.get(key)
            if isinstance(arr, list):
                items.extend(x for x in arr if isinstance(x, dict))
        if not items:
            items = [data]
    else:
        items = []

    results = []
    for d in items:
        props = d.get("properties")
        props = props if isinstance(props, dict) else {}
        geom = d.get("geometry")
        geom = geom if isinstance(geom, dict) else {}
        coords = geom.get("coordinates")

        alt = None
        if isinstance(coords, (list, tuple)) and len(coords) >= 2:
            lon, lat = coords[0], coords[1]
            if len(coords) >= 3:
                alt = coords[2]
        else:
            lat = loc_first(props, ("lat", "latitude", "LAT"))
            lat = lat if lat is not None else loc_first(d, ("lat", "latitude", "LAT"))
            lon = loc_first(props, ("lon", "lng", "long", "longitude", "LON"))
            lon = lon if lon is not None else loc_first(
                d, ("lon", "lng", "long", "longitude", "LON")
            )

        if lat in (None, "") or lon in (None, ""):
            continue

        try:
            lat_f = float(lat)
            lon_f = float(lon)
        except (TypeError, ValueError):
            raise HTTPException(400, "lat/lon 必须是数字")
        if not (-90.0 <= lat_f <= 90.0 and -180.0 <= lon_f <= 180.0):
            raise HTTPException(400, "坐标越界")

        acc = loc_first(props, ("accuracy", "acc", "horizontal_accuracy", "hacc"))
        if acc is None:
            acc = loc_first(d, ("accuracy", "acc", "horizontal_accuracy", "hacc"))
        if alt is None:
            alt = loc_first(props, ("altitude", "alt", "elevation"))
            if alt is None:
                alt = loc_first(d, ("altitude", "alt", "elevation"))

        ts_raw = loc_first(props, ("timestamp", "tst", "ts", "time", "recorded_at"))
        if ts_raw is None:
            ts_raw = loc_first(d, ("timestamp", "tst", "ts", "time", "recorded_at"))

        source = (
            loc_first(props, ("source",))
            or loc_first(d, ("source", "app", "_type"))
            or "http"
        )
        source = str(source)[:32]
        if source == "location":
            source = "owntracks"
        elif d.get("type") == "Feature" or "locations" in d:
            source = "overland"

        trigger = loc_first(props, ("trigger", "t"))
        if trigger is None:
            trigger = loc_first(d, ("trigger", "t"))
        monitoring_mode = loc_first(props, ("monitoring_mode", "m"))
        if monitoring_mode is None:
            monitoring_mode = loc_first(d, ("monitoring_mode", "m"))

        results.append(
            {
                "lat": lat_f,
                "lon": lon_f,
                "alt": _optional_number(alt),
                "accuracy": _optional_number(acc),
                "source": source,
                "ts": loc_timestamp(ts_raw),
                "trigger": None if trigger is None else str(trigger)[:16],
                "monitoring_mode": _optional_number(monitoring_mode),
                "_raw_item": d,
            }
        )

    if not results:
        raise HTTPException(400, "未找到有效 lat/lon")
    return results


def normalize_payload(data: Any) -> Dict[str, Any]:
    """保留单条解析兼容入口；批量报文取最后一个有效点。"""
    return normalize_payloads(data)[-1]


def is_owntracks_envelope(data: Any) -> bool:
    """识别 OwnTracks 单条/批量报文；status、waypoint 等报文本身不含坐标。"""
    if isinstance(data, dict):
        topic = str(data.get("topic") or "")
        return data.get("_type") is not None or topic.startswith("owntracks/")
    if isinstance(data, list) and data:
        return all(
            isinstance(x, dict)
            and (
                x.get("_type") is not None
                or str(x.get("topic") or "").startswith("owntracks/")
            )
            for x in data
        )
    return False


def is_owntracks_without_position(data: Any) -> bool:
    non_position_types = {
        "status",
        "waypoint",
        "waypoints",
        "cmd",
        "lwt",
        "dump",
        "card",
        "configuration",
        "beacon",
    }
    if isinstance(data, dict):
        msg_type = data.get("_type")
        if msg_type in non_position_types:
            return True
        # OwnTracks 批量位置数组由 locations/data/items 包装；没有坐标时按协议空响应处理。
        if is_owntracks_envelope(data) and msg_type not in {"location", "transition"}:
            return True
    if isinstance(data, list) and data and is_owntracks_envelope(data):
        return all(
            isinstance(x, dict) and x.get("_type") in non_position_types for x in data
        )
    return False

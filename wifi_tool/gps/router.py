"""GPS HTTP 路由；响应结构与原 main.py 保持一致。"""

from __future__ import annotations

import asyncio
import json
import time
import urllib.error
import urllib.request
from urllib.parse import parse_qsl

from fastapi import APIRouter, HTTPException, Request, Response

from . import parsers, service
from .registry import SelectionConflict

router = APIRouter(tags=["gps"])


def _center_config() -> tuple[dict, dict]:
    runtime = service.get_runtime()
    library = runtime.storage.library_dir
    config = {}
    status = {}
    try:
        config = json.loads((library / "edge_sync.json").read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        pass
    try:
        status = json.loads((library / "edge_sync_status.json").read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        pass
    return config, status


def _http_ingest_enabled() -> bool:
    runtime = service.get_runtime()
    return bool(runtime.storage.load_settings().get("http_ingest_enabled", True))


def _center_base_url(config: dict, status: dict) -> str:
    active = str(status.get("active_endpoint") or "")
    base = ""
    if active == "wan":
        base = str(config.get("center_wan_url") or status.get("center_wan_url") or "")
    if not base:
        base = str(config.get("center_lan_url") or status.get("center_lan_url") or "")
    if not base:
        endpoints = config.get("endpoints") if isinstance(config.get("endpoints"), list) else []
        for ep in endpoints:
            if isinstance(ep, dict) and ep.get("name") == active and ep.get("url"):
                base = str(ep["url"])
                break
    return base.rstrip("/")


def _center_request_json(path: str, timeout: float = 2.5):
    """从 FTW 中心读取数据；失败时返回 None，由 Pi 本地状态兜底。"""
    config, status = _center_config()
    base = _center_base_url(config, status)
    token = str(config.get("token") or "")
    if not base or not token:
        return None

    url = base + path
    req = urllib.request.Request(url, headers={"X-Edge-Token": token, "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8", errors="replace"))
    except (OSError, urllib.error.URLError, json.JSONDecodeError, TimeoutError):
        return None


def _forward_location_to_center(raw: bytes, content_type: str, query_string: str):
    """中心链路健康时，把仍发到 Pi 的旧手机地址无状态转发到 FTW。

    返回 (status, body, content_type)；中心不可达或 5xx 时返回 None，调用方走本地兜底。
    4xx 是协议/鉴权响应，直接透传，避免 Pi 把坏报文当本地降级成功处理。
    """
    config, status = _center_config()
    base = _center_base_url(config, status)
    token = str(config.get("token") or "")
    if not base or not token:
        return None

    lan = status.get("lan") if isinstance(status.get("lan"), dict) else {}
    last_success = status.get("last_success_ts")
    try:
        fresh_success = last_success and time.time() - float(last_success) <= 45
    except (TypeError, ValueError):
        fresh_success = False
    if lan.get("ok") is not True or not fresh_success:
        return None

    path = "/api/location"
    if query_string:
        path += "?" + query_string
    headers = {"X-Edge-Token": token, "Accept": "application/json"}
    if content_type:
        headers["Content-Type"] = content_type
    req = urllib.request.Request(base + path, data=raw, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=8) as resp:
            body = resp.read()
            ctype = resp.headers.get("Content-Type", "application/json")
            return resp.status, body, ctype
    except urllib.error.HTTPError as exc:
        if 400 <= exc.code < 500:
            return exc.code, exc.read(), exc.headers.get("Content-Type", "application/json")
        return None
    except (OSError, TimeoutError):
        return None


@router.get("/api/location/events")
async def location_events_get(limit: int = 20):
    limit = max(1, min(100, int(limit or 20)))
    center = _center_request_json(f"/api/location/events?limit={limit}")
    if isinstance(center, dict) and isinstance(center.get("events"), list):
        center["source"] = "ftw-center"
        return center

    runtime = service.get_runtime()
    events = []
    try:
        if runtime.storage.event_file.exists():
            with runtime.storage.event_file.open("r", encoding="utf-8") as f:
                lines = f.readlines()[-limit:]
            for line in reversed(lines):
                try:
                    events.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
    except OSError:
        pass
    return {"events": events, "source": "edge-local"}


@router.get("/api/location/samples")
async def location_samples_get(
    start_ts: float | None = None,
    end_ts: float | None = None,
    source: str = "",
    limit: int = 500,
    order: str = "asc",
):
    runtime = service.get_runtime()
    limit = max(1, min(int(limit or 500), 2000))
    order = "desc" if str(order).lower() == "desc" else "asc"
    samples = runtime.query_samples(
        start_ts=start_ts,
        end_ts=end_ts,
        source=source,
        limit=limit,
        order=order,
    )
    return {"count": len(samples), "samples": samples}


@router.get("/api/edge-sync")
async def edge_sync_get():
    """读取边缘同步 agent 写入的中心链路状态；agent 独立运行，不影响 GPS 主链路。"""
    runtime = service.get_runtime()
    library = runtime.storage.library_dir
    status_path = library / "edge_sync_status.json"
    config_path = library / "edge_sync.json"

    status = {}
    try:
        status = json.loads(status_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        status = {}

    config = {}
    try:
        config = json.loads(config_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        config = {}

    lan_url = status.get("center_lan_url") or config.get("center_lan_url") or ""
    wan_url = status.get("center_wan_url") or config.get("center_wan_url") or ""
    if not status:
        status = {
            "running": False,
            "agent_state": "not_installed" if not config else "starting",
            "lan": {"state": "unknown", "ok": False},
            "wan": {"state": "unknown", "ok": False},
            "last_error": "同步 agent 尚未上报状态",
        }
    status.setdefault("center_lan_url", lan_url)
    status.setdefault("center_wan_url", wan_url)
    status["config_present"] = bool(config)
    return status


@router.post("/api/location/selection")
async def location_selection_set(request: Request):
    runtime = service.get_runtime()
    try:
        body = await request.json()
    except json.JSONDecodeError:
        raise HTTPException(400, "JSON 解析失败")
    mode = str((body or {}).get("mode") or "priority").strip()
    allowed = {"priority", "lock:owntracks", "lock:gpslogger"}
    if mode not in allowed:
        raise HTTPException(400, "不支持的定位选择模式")

    try:
        snapshot = runtime.set_selection_mode(mode)
    except SelectionConflict as exc:
        raise HTTPException(409, str(exc))

    return {
        "ok": True,
        "active": snapshot["active"],
        "active_source": snapshot["active_source"],
        "selection_reason": snapshot["selection_reason"],
        "selection_mode": snapshot["selection_mode"],
        "sources": snapshot["sources"],
    }


@router.get("/api/location/ingest-settings")
async def location_ingest_settings_get():
    runtime = service.get_runtime()
    return runtime.storage.load_settings()


@router.post("/api/location/ingest-settings")
async def location_ingest_settings_set(request: Request):
    runtime = service.get_runtime()
    try:
        body = await request.json()
    except json.JSONDecodeError:
        raise HTTPException(400, "JSON 解析失败")
    if not isinstance(body, dict) or not isinstance(body.get("enabled"), bool):
        raise HTTPException(400, "enabled 必须为布尔值")
    settings = runtime.storage.save_settings({"http_ingest_enabled": body["enabled"]})
    return {"ok": True, **settings}


@router.get("/api/location")
async def location_get():
    # 正常情况下手机直连 FTW；Pi 页面优先展示 edge agent 拉回的中心快照。
    ingest_enabled = _http_ingest_enabled()
    center = service.center_location_response(max_age_sec=90)
    if center is not None:
        center["direct_ingest_enabled"] = ingest_enabled
        return center

    snapshot = service.build_location_snapshot()
    out = dict(snapshot["active"])
    out["active"] = dict(snapshot["active"])
    out.update(
        {
            "active_source": snapshot["active_source"],
            "selection_reason": snapshot["selection_reason"],
            "selection_mode": snapshot["selection_mode"],
            "fallback_sec": snapshot["fallback_sec"],
            "stale_warn_sec": snapshot["stale_warn_sec"],
            "priority_order": snapshot["priority_order"],
            "sources": snapshot["sources"],
            "server_time": snapshot["server_time"],
            "direct_ingest_enabled": ingest_enabled,
        }
    )
    return out


@router.post("/api/location")
async def location_post(request: Request):
    if not _http_ingest_enabled():
        raise HTTPException(
            403,
            "Pi 局域网上报入口已关闭；设备应直接上报 FTW，Pi 仅从中心读取定位状态",
        )

    runtime = service.get_runtime()
    raw = await request.body()
    client_ip = request.client.host if request.client else ""
    content_type = request.headers.get("content-type", "").lower()

    forwarded = await asyncio.to_thread(
        _forward_location_to_center,
        raw,
        content_type,
        request.url.query,
    )
    if forwarded is not None:
        status_code, body, response_type = forwarded
        return Response(content=body, status_code=status_code, media_type=response_type)

    data = None

    if "application/json" in content_type:
        try:
            data = json.loads(raw.decode("utf-8")) if raw else {}
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise HTTPException(400, "JSON 解析失败")
    elif "form" in content_type:
        form = await request.form()
        data = dict(form)
    elif raw:
        text = raw.decode("utf-8", errors="ignore")
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            data = dict(parse_qsl(text))

    query = dict(request.query_params)
    if query:
        if isinstance(data, dict):
            merged = dict(query)
            merged.update(data)
            data = merged
        elif data is None:
            data = query

    identity = parsers.extract_identity(data)

    if parsers.is_owntracks_without_position(data):
        msg_type = data.get("_type") if isinstance(data, dict) else "batch"
        runtime.record_source_presence("owntracks", client_ip, data, str(msg_type))
        runtime.append_location_event(
            {
                "remote": client_ip,
                "kind": "ignored_protocol_message",
                "protocol": "owntracks",
                "msg_type": str(msg_type),
                "device_id": identity.get("device_id", ""),
                "tracker_id": identity.get("tracker_id", ""),
            }
        )
        return []

    try:
        locations = parsers.normalize_payloads(data)
    except HTTPException as exc:
        # OwnTracks 会先上报 status 等非位置消息；协议要求 HTTP 响应为命令数组。
        if exc.status_code == 400 and parsers.is_owntracks_envelope(data):
            msg_type = str(data.get("_type")) if isinstance(data, dict) else "batch"
            runtime.record_source_presence("owntracks", client_ip, data, msg_type)
            runtime.append_location_event(
                {
                    "remote": client_ip,
                    "kind": "unaccepted_owntracks_message",
                    "error": str(exc.detail),
                    "msg_type": msg_type,
                    "device_id": identity.get("device_id", ""),
                    "tracker_id": identity.get("tracker_id", ""),
                    "payload": data,
                }
            )
            return []
        raise

    results = []
    for loc in locations:
        raw_item = loc.pop("_raw_item", data)
        result = runtime.ingest_location(loc, client_ip, raw_item)
        results.append(result)
        item_identity = result.get("identity") or identity

        if not result.get("duplicate") and loc["source"] != "gpslogger":
            runtime.append_location_event(
                {
                    "remote": client_ip,
                    "kind": "location",
                    "source": loc["source"],
                    "active_source": result["active_source"],
                    "selection_reason": result["selection_reason"],
                    "lat": loc["lat"],
                    "lon": loc["lon"],
                    "accuracy": loc.get("accuracy"),
                    "ts": loc.get("ts"),
                    "received_ts": result.get("received_ts"),
                    "is_backfill": result.get("is_backfill", False),
                    "superseded": result.get("superseded", False),
                    "ingest_delay_sec": result.get("ingest_delay_sec"),
                    "trigger": loc.get("trigger"),
                    "monitoring_mode": loc.get("monitoring_mode"),
                    "device_id": item_identity.get("device_id", ""),
                    "tracker_id": item_identity.get("tracker_id", ""),
                }
            )

    last = results[-1]
    active_location = last["active"]
    active_source = last["active_source"]
    selection_reason = last["selection_reason"]

    # OwnTracks HTTP 模式把响应体当作可选命令数组；返回对象可能被记为协议告警。
    if all(loc["source"] == "owntracks" for loc in locations):
        return []
    response = {
        "ok": True,
        "location": active_location,
        "active_source": active_source,
        "selection_reason": selection_reason,
    }
    if len(locations) > 1:
        response.update(
            {
                "received": len(locations),
                "stored": sum(not r.get("duplicate") for r in results),
                "duplicates": sum(bool(r.get("duplicate")) for r in results),
                "backfill": sum(bool(r.get("is_backfill")) for r in results),
            }
        )
    return response

"""AirWave FTW 中心观测服务。

只负责中心接收、持久化、节点状态和观测页面；不直接控制 Pi 扫描。
"""

from __future__ import annotations

import json
import os
import secrets
import sys
import time
from pathlib import Path
from typing import Any, Dict, Optional

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from fastapi.security import HTTPBasic, HTTPBasicCredentials

from db import CenterDB, now_ts

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = Path(os.environ.get("AIRWAVE_CENTER_DATA", BASE_DIR / "center_data"))
WEB_DIR = BASE_DIR / "web"
SCAN_DIR = DATA_DIR / "scans"
CONFIG_PATH = DATA_DIR / "config.json"
DB_PATH = DATA_DIR / "airwave_center.db"
OWNTRACKS_COMMAND_QUEUE_PATH = DATA_DIR / "owntracks_command_queue.json"
OWNTRACKS_LAST_PROTOCOL_PATH = DATA_DIR / "owntracks_last_protocol.json"

WIFI_TOOL = BASE_DIR.parent / "wifi_tool"
if WIFI_TOOL.exists():
    sys.path.insert(0, str(WIFI_TOOL))

from gps import parsers, service as gps_service  # noqa: E402
from gps.samples import sample_dedupe_key  # noqa: E402

security = HTTPBasic(auto_error=False)
app = FastAPI(title="AirWave Observation Center", docs_url="/api/docs", openapi_url="/api/openapi.json")
db = CenterDB(DB_PATH)
# 手机直连中心时复用 Pi 同一套选源、去重、补传和事件口径；这是中心侧运行状态库。
gps_runtime = gps_service.configure(DATA_DIR / "gps_runtime")


def scan_source_filter() -> str:
    """扫描批次匹配跟随中心锁定源；优先级模式不额外限制来源。"""
    try:
        snapshot = gps_runtime.build_location_snapshot()
        mode = str(snapshot.get("selection_mode") or "")
        if mode.startswith("lock:"):
            return mode.split(":", 1)[1].strip()
    except Exception:
        return ""
    return ""


# OwnTracks HTTP 响应只支持官方 HTTP 文档列出的有限 cmd；setConfiguration 走 MQTT/配置文件通道。
OWNTRACKS_HTTP_CMD_ACTIONS = {"dump", "reportLocation", "reportSteps", "setWaypoints"}
_owntracks_queue_lock = __import__("threading").Lock()
_OWNTRACKS_SECRET_KEYS = {
    "password", "passphrase", "encryptionkey", "key", "token", "secret",
    "clientpkcs", "tlspassword", "tlsclientcrtpassword", "intentauthkey",
}


def _read_json_file(path: Path, default: Any) -> Any:
    try:
        if path.exists():
            return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        pass
    return default


def _write_json_atomic(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(value, ensure_ascii=False, indent=2), encoding="utf-8")
    tmp.replace(path)


def queue_owntracks_commands(commands: Any) -> list[Dict[str, Any]]:
    if isinstance(commands, dict):
        commands = [commands]
    if not isinstance(commands, list):
        raise HTTPException(400, "commands 必须是对象或数组")

    queued: list[Dict[str, Any]] = []
    with _owntracks_queue_lock:
        current = _read_json_file(OWNTRACKS_COMMAND_QUEUE_PATH, [])
        if not isinstance(current, list):
            current = []
        for item in commands:
            if not isinstance(item, dict):
                raise HTTPException(400, "每条命令必须是 JSON 对象")
            action = str(item.get("action") or "").strip()
            if item.get("_type") not in (None, "cmd") or action not in OWNTRACKS_HTTP_CMD_ACTIONS:
                raise HTTPException(
                    400,
                    f"HTTP 通道仅支持: {', '.join(sorted(OWNTRACKS_HTTP_CMD_ACTIONS))}",
                )
            cmd = {"_type": "cmd", "action": action}
            for key in ("waypoints", "configuration", "from", "to"):
                if key in item:
                    cmd[key] = item[key]
            current.append(cmd)
            queued.append(cmd)
        _write_json_atomic(OWNTRACKS_COMMAND_QUEUE_PATH, current[-100:])
    return queued


def pop_owntracks_commands() -> list[Dict[str, Any]]:
    with _owntracks_queue_lock:
        commands = _read_json_file(OWNTRACKS_COMMAND_QUEUE_PATH, [])
        if not isinstance(commands, list) or not commands:
            return []
        _write_json_atomic(OWNTRACKS_COMMAND_QUEUE_PATH, [])
        return [x for x in commands if isinstance(x, dict)]


def redact_owntracks_payload(value: Any) -> Any:
    if isinstance(value, dict):
        result = {}
        for k, v in value.items():
            if str(k).lower().replace("_", "") in _OWNTRACKS_SECRET_KEYS:
                result[k] = "***redacted***"
            else:
                result[k] = redact_owntracks_payload(v)
        return result
    if isinstance(value, list):
        return [redact_owntracks_payload(v) for v in value[:200]]
    return value


def record_owntracks_protocol(data: Any, msg_type: str, identity: Dict[str, str]) -> None:
    try:
        record = {
            "received_ts": now_ts(),
            "msg_type": msg_type,
            "device_id": identity.get("device_id", ""),
            "tracker_id": identity.get("tracker_id", ""),
            "payload": redact_owntracks_payload(data),
        }
        _write_json_atomic(OWNTRACKS_LAST_PROTOCOL_PATH, record)
    except Exception:
        pass


def load_config() -> Dict[str, Any]:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    if CONFIG_PATH.exists():
        try:
            cfg = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            cfg = {}
    else:
        cfg = {}
    changed = False
    if not cfg.get("basic_user"):
        cfg["basic_user"] = "user"
        changed = True
    if not cfg.get("basic_password"):
        # 与外场写入代理同一组用户口令；优先取环境变量，未提供则生成随机值并只保存在本机配置文件。
        cfg["basic_password"] = os.environ.get("AIRWAVE_CENTER_PASSWORD") or secrets.token_urlsafe(16)
        changed = True
    if not cfg.get("edge_token"):
        cfg["edge_token"] = secrets.token_urlsafe(36)
        changed = True
    if not cfg.get("track_token"):
        # 可放进手机/PC 轨迹页 URL，只能打开轨迹页和写 /api/location，不能读中心数据。
        cfg["track_token"] = secrets.token_urlsafe(24)
        changed = True
    if "wan_url" not in cfg:
        cfg["wan_url"] = os.environ.get("AIRWAVE_CENTER_WAN_URL", "")
        changed = True
    if changed:
        CONFIG_PATH.write_text(json.dumps(cfg, ensure_ascii=False, indent=2), encoding="utf-8")
        try:
            CONFIG_PATH.chmod(0o600)
        except OSError:
            pass
    return cfg


CONFIG = load_config()


def request_client_ip(request: Request) -> str:
    direct_ip = request.client.host if request.client else ""
    # 只有本机 TLS 白名单代理转发时才信任 X-Forwarded-For，避免外网请求伪造来源。
    if direct_ip in {"127.0.0.1", "::1"}:
        forwarded = request.headers.get("x-forwarded-for", "")
        first = forwarded.split(",", 1)[0].strip()
        if first:
            return first
    return direct_ip


def require_browser(credentials: Optional[HTTPBasicCredentials] = Depends(security)) -> None:
    if credentials is None:
        raise HTTPException(
            status_code=401,
            detail="需要认证",
            headers={"WWW-Authenticate": 'Basic realm="AirWave Center"'},
        )
    user_ok = secrets.compare_digest(str(credentials.username), str(CONFIG["basic_user"]))
    pass_ok = secrets.compare_digest(str(credentials.password), str(CONFIG["basic_password"]))
    if not (user_ok and pass_ok):
        raise HTTPException(
            status_code=401,
            detail="用户名或密码错误",
            headers={"WWW-Authenticate": 'Basic realm="AirWave Center"'},
        )


def require_edge_token(x_edge_token: str = Header(default="")) -> None:
    expected = str(CONFIG.get("edge_token") or "")
    if not expected or not secrets.compare_digest(x_edge_token, expected):
        raise HTTPException(status_code=401, detail="edge token 无效")


def phone_access_allowed(
    request: Request,
    credentials: Optional[HTTPBasicCredentials],
    x_edge_token: str,
) -> bool:
    if x_edge_token and secrets.compare_digest(x_edge_token, str(CONFIG.get("edge_token") or "")):
        return True
    if credentials is not None:
        user_ok = secrets.compare_digest(str(credentials.username), str(CONFIG["basic_user"]))
        pass_ok = secrets.compare_digest(str(credentials.password), str(CONFIG["basic_password"]))
        if user_ok and pass_ok:
            return True
    query_token = request.query_params.get("token") or request.query_params.get("key") or ""
    if query_token and secrets.compare_digest(query_token, str(CONFIG.get("edge_token") or "")):
        return True
    return False


def require_phone_access(
    request: Request,
    credentials: Optional[HTTPBasicCredentials] = Depends(security),
    x_edge_token: str = Header(default=""),
) -> None:
    if not phone_access_allowed(request, credentials, x_edge_token):
        raise HTTPException(
            status_code=401,
            detail="需要认证",
            headers={"WWW-Authenticate": 'Basic realm="AirWave Center"'},
        )


def track_token_matches(request: Request, x_track_token: str = "") -> bool:
    expected = str(CONFIG.get("track_token") or "")
    if not expected:
        return False
    supplied = x_track_token or request.query_params.get("track_token") or request.query_params.get("token") or ""
    return bool(supplied) and secrets.compare_digest(str(supplied), expected)


def require_track_page(
    request: Request,
    credentials: Optional[HTTPBasicCredentials] = Depends(security),
    x_track_token: str = Header(default=""),
) -> None:
    if track_token_matches(request, x_track_token):
        return
    if credentials is not None:
        user_ok = secrets.compare_digest(str(credentials.username), str(CONFIG["basic_user"]))
        pass_ok = secrets.compare_digest(str(credentials.password), str(CONFIG["basic_password"]))
        if user_ok and pass_ok:
            return
    raise HTTPException(
        status_code=401,
        detail="需要轨迹接入 token",
        headers={"WWW-Authenticate": 'Basic realm="AirWave Track"'},
    )


def require_location_ingest(
    request: Request,
    credentials: Optional[HTTPBasicCredentials] = Depends(security),
    x_edge_token: str = Header(default=""),
    x_track_token: str = Header(default=""),
) -> None:
    if phone_access_allowed(request, credentials, x_edge_token):
        return
    if track_token_matches(request, x_track_token):
        return
    raise HTTPException(
        status_code=401,
        detail="需要定位写入凭证",
        headers={"WWW-Authenticate": 'Basic realm="AirWave Location"'},
    )


def location_snapshot_response() -> Dict[str, Any]:
    snapshot = gps_runtime.build_location_snapshot()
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
            "center_authoritative": True,
        }
    )
    return out


def feed_gps_runtime(row: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """把中心库/边缘批次中的一条样本送入与 Pi 同口径的选源运行时。"""
    raw = row.get("raw")
    if not isinstance(raw, dict):
        try:
            raw = json.loads(str(row.get("raw_json") or "{}"))
        except (TypeError, json.JSONDecodeError):
            raw = {}
    if not isinstance(raw, dict):
        raw = {}

    device_ts = row.get("device_ts") or row.get("ts")
    if device_ts is None or row.get("lat") is None or row.get("lon") is None:
        return None

    loc = {
        "source": row.get("source") or "http",
        "lat": float(row["lat"]),
        "lon": float(row["lon"]),
        "ts": float(device_ts),
    }
    for key in ("alt", "accuracy", "trigger", "monitoring_mode"):
        if row.get(key) is not None:
            loc[key] = row[key]
    return gps_runtime.ingest_location(
        loc,
        str(row.get("remote") or "edge-sync"),
        raw,
    )


def bootstrap_gps_runtime() -> int:
    count = 0
    for row in db.latest_gps_by_source():
        feed_gps_runtime(row)
        count += 1
    return count


BOOTSTRAPPED_SOURCES = bootstrap_gps_runtime()


@app.get("/api/health")
def health() -> Dict[str, Any]:
    return {"ok": True, "service": "airwave-center", "ts": now_ts()}


@app.get("/", response_class=HTMLResponse)
def index(_: None = Depends(require_browser)) -> HTMLResponse:
    html_path = WEB_DIR / "index.html"
    return HTMLResponse(html_path.read_text(encoding="utf-8"))


@app.get("/track", response_class=HTMLResponse)
def track_page(_: None = Depends(require_track_page)) -> HTMLResponse:
    html_path = WEB_DIR / "track.html"
    return HTMLResponse(html_path.read_text(encoding="utf-8"))


@app.get("/api/config")
def public_config(_: None = Depends(require_browser)) -> Dict[str, Any]:
    return {
        "lan_url": os.environ.get("AIRWAVE_CENTER_LAN_URL", ""),
        "wan_url": CONFIG.get("wan_url", ""),
        "public_base_url": os.environ.get("AIRWAVE_PUBLIC_BASE_URL", ""),
        "track_token": CONFIG.get("track_token", ""),
        "server_time": now_ts(),
    }


@app.get("/api/nodes")
def nodes(_: None = Depends(require_browser)) -> Dict[str, Any]:
    return {"nodes": db.list_nodes(), "server_time": now_ts()}


@app.get("/api/gps/samples")
def gps_samples(
    node_id: str = "",
    source: str = "",
    hours: float = 24,
    start_ts: Optional[float] = None,
    end_ts: Optional[float] = None,
    limit: int = 3000,
    _: None = Depends(require_browser),
) -> Dict[str, Any]:
    if start_ts is None and hours > 0:
        start_ts = now_ts() - max(1.0, float(hours)) * 3600.0
    samples = db.list_gps(
        node_id=node_id,
        source=source,
        start_ts=start_ts,
        end_ts=end_ts,
        limit=limit,
    )
    return {"count": len(samples), "samples": samples}


@app.get("/api/scans")
def scans(node_id: str = "", limit: int = 100, _: None = Depends(require_browser)) -> Dict[str, Any]:
    return {"scans": db.list_scans(node_id=node_id, limit=limit)}


@app.get("/api/target-events")
def target_events(
    node_id: str = "",
    scan_id: str = "",
    target_type: str = "",
    q: str = "",
    source: str = "",
    hours: float = 24,
    start_ts: Optional[float] = None,
    end_ts: Optional[float] = None,
    limit: int = 20000,
    _: None = Depends(require_browser),
) -> Dict[str, Any]:
    if start_ts is None and hours > 0:
        start_ts = now_ts() - max(1.0, float(hours)) * 3600.0
    events = db.list_target_events(
        node_id=node_id,
        scan_id=scan_id,
        target_type=target_type,
        mac=q,
        start_ts=start_ts,
        end_ts=end_ts,
        gps_source=source,
        limit=limit,
    )
    return {
        "count": len(events),
        "truncated": len(events) >= min(max(1, int(limit)), 50000),
        "events": events,
    }


@app.post("/api/edge/status")
async def edge_status(request: Request, _: None = Depends(require_edge_token)) -> Dict[str, Any]:
    body = await request.json()
    node_id = str(body.get("node_id") or "").strip()
    if not node_id:
        raise HTTPException(400, "缺少 node_id")
    status = body.get("status") if isinstance(body.get("status"), dict) else body
    db.upsert_node_status(
        node_id,
        status,
        lan_url=str(body.get("lan_url") or status.get("center_lan_url") or ""),
        wan_url=str(body.get("wan_url") or status.get("center_wan_url") or ""),
        name=str(body.get("name") or ""),
    )
    return {"ok": True, "server_ts": now_ts()}


@app.post("/api/edge/gps/batch")
async def edge_gps_batch(request: Request, _: None = Depends(require_edge_token)) -> Dict[str, Any]:
    body = await request.json()
    node_id = str(body.get("node_id") or "").strip()
    samples = body.get("samples")
    if not node_id or not isinstance(samples, list):
        raise HTTPException(400, "需要 node_id 和 samples[]")
    if len(samples) > 2000:
        raise HTTPException(413, "单批最多 2000 条")
    result = db.insert_gps_batch(
        node_id,
        samples,
        source_filter=scan_source_filter(),
    )

    # 只把本批每个来源的最新设备点送入选源状态，避免历史补传批次逐点重放覆盖。
    latest_by_source: Dict[str, Dict[str, Any]] = {}
    for sample in samples:
        source = str(sample.get("source") or "http")
        try:
            ts = float(sample.get("device_ts") or sample.get("ts") or 0)
        except (TypeError, ValueError):
            ts = 0.0
        old = latest_by_source.get(source)
        if old is None or ts >= float(old.get("device_ts") or old.get("ts") or 0):
            latest_by_source[source] = sample
    for sample in latest_by_source.values():
        feed_gps_runtime(sample)

    db.upsert_node_status(node_id, {"last_gps_push": result, "last_seen_ts": now_ts()})
    return result


@app.post("/api/edge/scans")
async def edge_scan_upload(request: Request, _: None = Depends(require_edge_token)) -> Dict[str, Any]:
    body = await request.json()
    node_id = str(body.get("node_id") or "").strip()
    scan = body.get("scan")
    filename = str(body.get("filename") or "")
    sha256 = str(body.get("sha256") or "")
    if not node_id or not isinstance(scan, dict):
        raise HTTPException(400, "需要 node_id 和 scan 对象")

    scan_id = str(scan.get("scan_id") or Path(filename).stem)
    node_dir = SCAN_DIR / node_id
    node_dir.mkdir(parents=True, exist_ok=True)
    stored = node_dir / f"{scan_id}.json"
    raw_text = json.dumps(scan, ensure_ascii=False, default=str)
    if not stored.exists():
        stored.write_text(raw_text, encoding="utf-8")
    result = db.upsert_scan(
        node_id,
        filename,
        sha256,
        scan,
        json.dumps({"stored_file": str(stored)}, ensure_ascii=False),
        size=len(raw_text.encode("utf-8")),
        source_filter=scan_source_filter(),
    )
    db.upsert_node_status(node_id, {"last_scan_push": result, "last_seen_ts": now_ts()})
    return result


@app.get("/api/location")
def phone_location_get(_: None = Depends(require_phone_access)) -> Dict[str, Any]:
    """供 Pi 边缘页面/agent 读取中心当前激活坐标，响应与 Pi GET /api/location 对齐。"""
    return location_snapshot_response()


@app.get("/api/location/events")
def phone_location_events_get(
    limit: int = 20,
    _: None = Depends(require_phone_access),
) -> Dict[str, Any]:
    limit = max(1, min(100, int(limit or 20)))
    event_file = gps_runtime.storage.event_file
    events = []
    try:
        if event_file.exists():
            with event_file.open("r", encoding="utf-8") as f:
                lines = f.readlines()[-limit:]
            for line in reversed(lines):
                try:
                    events.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
    except OSError:
        pass
    return {"events": events}


@app.post("/api/location/selection")
async def phone_location_selection(
    request: Request,
    _: None = Depends(require_phone_access),
) -> Dict[str, Any]:
    try:
        body = await request.json()
    except json.JSONDecodeError:
        raise HTTPException(400, "JSON 解析失败")
    mode = str((body or {}).get("mode") or "priority").strip()
    try:
        snapshot = gps_runtime.set_selection_mode(mode)
    except Exception as exc:
        raise HTTPException(409, str(exc))
    return {
        "ok": True,
        "active": snapshot["active"],
        "active_source": snapshot["active_source"],
        "selection_reason": snapshot["selection_reason"],
        "selection_mode": snapshot["selection_mode"],
        "sources": snapshot["sources"],
    }


@app.post("/api/location")
async def phone_location(
    request: Request,
    _: None = Depends(require_location_ingest),
) -> Any:
    """手机直连 FTW 中心的主入库端点；协议、选源、事件和去重口径与 Pi 保持一致。"""
    from urllib.parse import parse_qsl

    raw = await request.body()
    content_type = request.headers.get("content-type", "").lower()
    data: Any = None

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
    else:
        data = {}

    query = dict(request.query_params)
    # token/key 是鉴权参数，不进入定位业务字段，避免改变去重自然键。
    query.pop("token", None)
    query.pop("key", None)
    query.pop("track_token", None)
    if query:
        if isinstance(data, dict):
            merged = dict(query)
            merged.update(data)
            data = merged
        elif data is None:
            data = query

    client_ip = request_client_ip(request)
    identity = parsers.extract_identity(data) if isinstance(data, dict) else {}

    if parsers.is_owntracks_without_position(data):
        msg_type = data.get("_type") if isinstance(data, dict) else "status"
        record_owntracks_protocol(data, str(msg_type), identity)
        gps_runtime.record_source_presence("owntracks", client_ip, data, str(msg_type))
        gps_runtime.append_location_event(
            {
                "remote": client_ip,
                "kind": "ignored_protocol_message",
                "protocol": "owntracks",
                "msg_type": str(msg_type),
                "device_id": identity.get("device_id", ""),
                "tracker_id": identity.get("tracker_id", ""),
            }
        )
        return pop_owntracks_commands()

    try:
        locations = parsers.normalize_payloads(data)
    except HTTPException as exc:
        if exc.status_code == 400 and parsers.is_owntracks_envelope(data):
            msg_type = str(data.get("_type")) if isinstance(data, dict) else "batch"
            gps_runtime.record_source_presence("owntracks", client_ip, data, msg_type)
            gps_runtime.append_location_event(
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
    center_rows = []
    for loc in locations:
        raw_item = loc.pop("_raw_item", data)
        result = gps_runtime.ingest_location(loc, client_ip, raw_item)
        results.append(result)
        item_identity = result.get("identity") or identity
        sample = result.get("sample") or {}

        if not result.get("duplicate") and loc.get("source") != "gpslogger":
            gps_runtime.append_location_event(
                {
                    "remote": client_ip,
                    "kind": "location",
                    "source": loc.get("source"),
                    "active_source": result.get("active_source"),
                    "selection_reason": result.get("selection_reason"),
                    "lat": loc.get("lat"),
                    "lon": loc.get("lon"),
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

        center_rows.append(
            {
                "dedupe_key": sample.get("dedupe_key"),
                "source": loc.get("source"),
                "device_id": item_identity.get("device_id", ""),
                "tracker_id": item_identity.get("tracker_id", ""),
                "device_ts": loc.get("ts"),
                "received_ts": result.get("received_ts"),
                "lat": loc.get("lat"),
                "lon": loc.get("lon"),
                "alt": loc.get("alt"),
                "accuracy": loc.get("accuracy"),
                "trigger": loc.get("trigger"),
                "monitoring_mode": loc.get("monitoring_mode"),
                "remote": client_ip,
                "is_backfill": result.get("is_backfill", False),
                "ingest_delay_sec": result.get("ingest_delay_sec"),
                "raw": raw_item,
            }
        )

    if center_rows:
        db.insert_gps_batch(
            "phone-direct",
            center_rows,
            source_filter=scan_source_filter(),
        )

    last = results[-1] if results else {}
    if all(str(loc.get("source")) == "owntracks" for loc in locations):
        return pop_owntracks_commands()
    response = {
        "ok": True,
        "location": last.get("active"),
        "active_source": last.get("active_source"),
        "selection_reason": last.get("selection_reason"),
        "center_authoritative": True,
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


@app.get("/api/owntracks/commands")
def owntracks_commands_get(_: None = Depends(require_browser)) -> Dict[str, Any]:
    return {
        "allowed_actions": sorted(OWNTRACKS_HTTP_CMD_ACTIONS),
        "commands": _read_json_file(OWNTRACKS_COMMAND_QUEUE_PATH, []),
    }


@app.post("/api/owntracks/commands")
async def owntracks_commands_post(
    request: Request,
    _: None = Depends(require_browser),
) -> Dict[str, Any]:
    try:
        payload = await request.json()
    except json.JSONDecodeError:
        raise HTTPException(400, "JSON 解析失败")
    if isinstance(payload, dict) and "commands" in payload:
        commands = payload.get("commands")
    elif isinstance(payload, dict) and payload.get("action"):
        commands = [payload]
    else:
        commands = payload
    return {"queued": queue_owntracks_commands(commands)}


@app.get("/api/owntracks/protocol")
def owntracks_protocol_get(_: None = Depends(require_browser)) -> Dict[str, Any]:
    return {"last": _read_json_file(OWNTRACKS_LAST_PROTOCOL_PATH, None)}


@app.exception_handler(Exception)
async def unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    return JSONResponse(status_code=500, content={"ok": False, "error": str(exc)[:500]})


if __name__ == "__main__":
    import uvicorn

    host = os.environ.get("AIRWAVE_CENTER_HOST", "0.0.0.0")
    port = int(os.environ.get("AIRWAVE_CENTER_PORT", "8010"))
    uvicorn.run(app, host=host, port=port, log_level="info")

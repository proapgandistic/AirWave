"""AirWave 中心观测库：节点、GPS 样本、扫描批次和同步游标。"""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from bisect import bisect_left
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

SH_TZ = timezone(timedelta(hours=8))

GPS_SOURCE_PRIORITY = {
    "owntracks": 100,
}
SCAN_GPS_MAX_GAP_SEC = 900.0
SCAN_GPS_MAX_INTERPOLATION_SPAN_SEC = 300.0


def now_ts() -> float:
    return time.time()


def parse_local_time(value: Any) -> Optional[float]:
    """把 AirWave 使用的 Asia/Shanghai 朴素时间字符串转成 epoch 秒。"""
    if value in (None, ""):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    text = str(value).strip()
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S"):
        try:
            return datetime.strptime(text[:19], fmt).replace(tzinfo=SH_TZ).timestamp()
        except ValueError:
            pass
    try:
        return datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


class CenterDB:
    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.lock = threading.RLock()
        self._init_schema()

    def connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.path), timeout=30, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        return conn

    def _init_schema(self) -> None:
        with self.lock, self.connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS nodes (
                    node_id TEXT PRIMARY KEY,
                    name TEXT NOT NULL DEFAULT '',
                    last_seen REAL,
                    lan_url TEXT NOT NULL DEFAULT '',
                    wan_url TEXT NOT NULL DEFAULT '',
                    status_json TEXT NOT NULL DEFAULT '{}',
                    created_at REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS gps_samples (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    node_id TEXT NOT NULL,
                    edge_id INTEGER,
                    dedupe_key TEXT NOT NULL UNIQUE,
                    source TEXT NOT NULL,
                    device_id TEXT NOT NULL DEFAULT '',
                    tracker_id TEXT NOT NULL DEFAULT '',
                    device_ts REAL,
                    received_ts REAL,
                    center_received_ts REAL NOT NULL,
                    lat REAL NOT NULL,
                    lon REAL NOT NULL,
                    alt REAL,
                    accuracy REAL,
                    trigger TEXT NOT NULL DEFAULT '',
                    monitoring_mode REAL,
                    remote TEXT NOT NULL DEFAULT '',
                    is_backfill INTEGER NOT NULL DEFAULT 0,
                    ingest_delay_sec REAL,
                    raw_json TEXT NOT NULL DEFAULT '{}'
                );

                CREATE INDEX IF NOT EXISTS idx_center_gps_device_ts ON gps_samples(device_ts);
                CREATE INDEX IF NOT EXISTS idx_center_gps_node_ts ON gps_samples(node_id, device_ts);
                CREATE INDEX IF NOT EXISTS idx_center_gps_source_ts ON gps_samples(source, device_ts);

                CREATE TABLE IF NOT EXISTS scan_batches (
                    scan_id TEXT PRIMARY KEY,
                    node_id TEXT NOT NULL,
                    filename TEXT NOT NULL DEFAULT '',
                    sha256 TEXT NOT NULL DEFAULT '',
                    started_at TEXT NOT NULL DEFAULT '',
                    ended_at TEXT NOT NULL DEFAULT '',
                    started_ts REAL,
                    ended_ts REAL,
                    duration INTEGER,
                    ap_count INTEGER,
                    station_count INTEGER,
                    gps_ts REAL,
                    gps_received_ts REAL,
                    gps_source TEXT NOT NULL DEFAULT '',
                    lat REAL,
                    lon REAL,
                    accuracy REAL,
                    match_method TEXT NOT NULL DEFAULT '',
                    match_target_ts REAL,
                    match_delta_sec REAL,
                    match_detail TEXT NOT NULL DEFAULT '{}',
                    size INTEGER NOT NULL DEFAULT 0,
                    received_ts REAL NOT NULL,
                    raw_json TEXT NOT NULL DEFAULT '{}'
                );

                CREATE INDEX IF NOT EXISTS idx_center_scans_node_time
                    ON scan_batches(node_id, started_ts);

                CREATE TABLE IF NOT EXISTS scan_target_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_id TEXT NOT NULL,
                    node_id TEXT NOT NULL,
                    target_type TEXT NOT NULL,
                    target_mac TEXT NOT NULL,
                    related_bssid TEXT NOT NULL DEFAULT '',
                    ssid TEXT NOT NULL DEFAULT '',
                    probed_essids TEXT NOT NULL DEFAULT '',
                    event_kind TEXT NOT NULL,
                    event_ts REAL NOT NULL,
                    event_time TEXT NOT NULL DEFAULT '',
                    first_seen_ts REAL,
                    last_seen_ts REAL,
                    span_sec REAL,
                    rssi INTEGER,
                    packets INTEGER,
                    channel TEXT NOT NULL DEFAULT '',
                    client_count INTEGER,
                    lat REAL,
                    lon REAL,
                    accuracy REAL,
                    match_method TEXT NOT NULL DEFAULT '',
                    match_delta_sec REAL,
                    before_gps_id INTEGER,
                    after_gps_id INTEGER,
                    gps_fraction REAL,
                    gps_source TEXT NOT NULL DEFAULT '',
                    detail_json TEXT NOT NULL DEFAULT '{}',
                    raw_json TEXT NOT NULL DEFAULT '{}',
                    created_ts REAL NOT NULL,
                    UNIQUE(scan_id, target_type, target_mac, related_bssid, event_kind, event_ts)
                );

                CREATE INDEX IF NOT EXISTS idx_target_events_ts
                    ON scan_target_events(event_ts);
                CREATE INDEX IF NOT EXISTS idx_target_events_mac
                    ON scan_target_events(target_mac);
                CREATE INDEX IF NOT EXISTS idx_target_events_scan
                    ON scan_target_events(scan_id);
                CREATE INDEX IF NOT EXISTS idx_target_events_type_ts
                    ON scan_target_events(target_type, event_ts);
                CREATE INDEX IF NOT EXISTS idx_target_events_gps
                    ON scan_target_events(lat, lon);

                CREATE TABLE IF NOT EXISTS ingest_cursors (
                    node_id TEXT NOT NULL,
                    stream TEXT NOT NULL,
                    last_edge_id INTEGER NOT NULL DEFAULT 0,
                    updated_at REAL NOT NULL,
                    PRIMARY KEY(node_id, stream)
                );
                """
            )
            existing = {
                row["name"] for row in conn.execute("PRAGMA table_info(scan_batches)").fetchall()
            }
            additions = {
                "lat": "REAL",
                "lon": "REAL",
                "accuracy": "REAL",
                "match_method": "TEXT NOT NULL DEFAULT ''",
                "match_target_ts": "REAL",
                "match_delta_sec": "REAL",
                "match_detail": "TEXT NOT NULL DEFAULT '{}'",
            }
            for name, declaration in additions.items():
                if name not in existing:
                    conn.execute(f"ALTER TABLE scan_batches ADD COLUMN {name} {declaration}")

        # 历史批次不做启动全量重算：扫描上传和 GPS 补传会按当前选源策略增量匹配，
        # 避免中心启动时对大量历史窗口逐点查询。

    @staticmethod
    def _row(row: sqlite3.Row) -> Dict[str, Any]:
        item = dict(row)
        for key in ("raw_json", "status_json", "match_detail"):
            if key in item:
                raw = item.pop(key) or "{}"
                out_key = {
                    "raw_json": "raw",
                    "status_json": "status",
                    "match_detail": "match",
                }[key]
                try:
                    item[out_key] = json.loads(raw)
                except json.JSONDecodeError:
                    item[out_key] = {}
        if "is_backfill" in item:
            item["is_backfill"] = bool(item["is_backfill"])
        return item

    def upsert_node_status(
        self,
        node_id: str,
        status: Dict[str, Any],
        *,
        lan_url: str = "",
        wan_url: str = "",
        name: str = "",
    ) -> None:
        ts = now_ts()
        with self.lock, self.connect() as conn:
            conn.execute(
                """
                INSERT INTO nodes(node_id, name, last_seen, lan_url, wan_url, status_json, created_at)
                VALUES(?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(node_id) DO UPDATE SET
                    name=COALESCE(NULLIF(excluded.name, ''), nodes.name),
                    last_seen=excluded.last_seen,
                    lan_url=excluded.lan_url,
                    wan_url=excluded.wan_url,
                    status_json=excluded.status_json
                """,
                (
                    node_id,
                    name or node_id,
                    ts,
                    lan_url,
                    wan_url,
                    json.dumps(status, ensure_ascii=False, default=str),
                    ts,
                ),
            )

    def list_nodes(self) -> List[Dict[str, Any]]:
        with self.lock, self.connect() as conn:
            rows = conn.execute("SELECT * FROM nodes ORDER BY node_id").fetchall()
        nodes = [self._row(r) for r in rows]
        for node in nodes:
            nid = node["node_id"]
            with self.lock, self.connect() as conn:
                node["gps_count"] = conn.execute(
                    "SELECT COUNT(*) FROM gps_samples WHERE node_id=?", (nid,)
                ).fetchone()[0]
                node["scan_count"] = conn.execute(
                    "SELECT COUNT(*) FROM scan_batches WHERE node_id=?", (nid,)
                ).fetchone()[0]
                node["last_gps_ts"] = conn.execute(
                    "SELECT MAX(device_ts) FROM gps_samples WHERE node_id=?", (nid,)
                ).fetchone()[0]
                node["last_scan_ts"] = conn.execute(
                    "SELECT MAX(started_ts) FROM scan_batches WHERE node_id=?", (nid,)
                ).fetchone()[0]
        return nodes

    def insert_gps_batch(
        self,
        node_id: str,
        samples: List[Dict[str, Any]],
        *,
        source_filter: str = "",
    ) -> Dict[str, Any]:
        accepted = 0
        duplicates = 0
        max_edge_id = 0
        min_device_ts: Optional[float] = None
        max_device_ts: Optional[float] = None
        center_ts = now_ts()
        with self.lock, self.connect() as conn:
            for s in samples:
                edge_id = s.get("id") or s.get("edge_id")
                try:
                    edge_id = int(edge_id) if edge_id is not None else None
                except (TypeError, ValueError):
                    edge_id = None
                if edge_id is not None:
                    max_edge_id = max(max_edge_id, edge_id)
                device_ts = _f(s.get("device_ts") or s.get("ts"))
                if device_ts is not None:
                    min_device_ts = device_ts if min_device_ts is None else min(min_device_ts, device_ts)
                    max_device_ts = device_ts if max_device_ts is None else max(max_device_ts, device_ts)
                raw = s.get("raw")
                if raw is None:
                    raw = {
                        k: v
                        for k, v in s.items()
                        if k not in {"raw_json", "raw"}
                    }
                raw_json = s.get("raw_json")
                if not isinstance(raw_json, str):
                    raw_json = json.dumps(raw, ensure_ascii=False, default=str)[:1_000_000]
                cur = conn.execute(
                    """
                    INSERT OR IGNORE INTO gps_samples(
                        node_id, edge_id, dedupe_key, source, device_id, tracker_id,
                        device_ts, received_ts, center_received_ts, lat, lon, alt, accuracy,
                        trigger, monitoring_mode, remote, is_backfill, ingest_delay_sec, raw_json
                    ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                    """,
                    (
                        node_id,
                        edge_id,
                        str(s.get("dedupe_key") or ""),
                        str(s.get("source") or "http")[:32],
                        str(s.get("device_id") or "")[:128],
                        str(s.get("tracker_id") or "")[:64],
                        device_ts,
                        _f(s.get("received_ts")),
                        center_ts,
                        _f(s.get("lat")),
                        _f(s.get("lon")),
                        _f(s.get("alt")),
                        _f(s.get("accuracy")),
                        str(s.get("trigger") or "")[:16],
                        _f(s.get("monitoring_mode")),
                        str(s.get("remote") or "")[:128],
                        1 if s.get("is_backfill") else 0,
                        _f(s.get("ingest_delay_sec")),
                        raw_json,
                    ),
                )
                if cur.rowcount == 1:
                    accepted += 1
                else:
                    duplicates += 1
            if max_edge_id:
                conn.execute(
                    """
                    INSERT INTO ingest_cursors(node_id, stream, last_edge_id, updated_at)
                    VALUES(?, 'gps', ?, ?)
                    ON CONFLICT(node_id, stream) DO UPDATE SET
                        last_edge_id=MAX(ingest_cursors.last_edge_id, excluded.last_edge_id),
                        updated_at=excluded.updated_at
                    """,
                    (node_id, max_edge_id, center_ts),
                )
        if min_device_ts is not None and max_device_ts is not None:
            try:
                self.reconcile_scan_locations(
                    limit=100,
                    start_ts=min_device_ts - 1800.0,
                    end_ts=max_device_ts + 1800.0,
                    only_retryable=True,
                    source_filter=source_filter,
                )
            except Exception:
                pass
        return {
            "ok": True,
            "accepted": accepted,
            "duplicates": duplicates,
            "max_edge_id": max_edge_id,
            "center_received_ts": center_ts,
        }

    def get_cursor(self, node_id: str, stream: str = "gps") -> int:
        with self.lock, self.connect() as conn:
            row = conn.execute(
                "SELECT last_edge_id FROM ingest_cursors WHERE node_id=? AND stream=?",
                (node_id, stream),
            ).fetchone()
        return int(row["last_edge_id"]) if row else 0

    def latest_gps_by_source(self) -> List[Dict[str, Any]]:
        """每个来源取设备时间最新的一条，用于中心选源状态冷启动。"""
        sql = """
            SELECT g.* FROM gps_samples g
            JOIN (
                SELECT source, MAX(device_ts) AS max_ts
                FROM gps_samples
                WHERE lat IS NOT NULL AND lon IS NOT NULL
                GROUP BY source
            ) m ON g.source=m.source AND g.device_ts=m.max_ts
            GROUP BY g.source
            ORDER BY g.source
        """
        with self.lock, self.connect() as conn:
            rows = conn.execute(sql).fetchall()
        return [self._row(r) for r in rows]

    def list_gps(
        self,
        *,
        node_id: str = "",
        source: str = "",
        start_ts: Optional[float] = None,
        end_ts: Optional[float] = None,
        limit: int = 1000,
    ) -> List[Dict[str, Any]]:
        where = []
        args: List[Any] = []
        if node_id:
            where.append("node_id=?")
            args.append(node_id)
        if source:
            where.append("source=?")
            args.append(source)
        if start_ts is not None:
            where.append("device_ts>=?")
            args.append(start_ts)
        if end_ts is not None:
            where.append("device_ts<=?")
            args.append(end_ts)
        sql = "SELECT * FROM gps_samples"
        if where:
            sql += " WHERE " + " AND ".join(where)
        sql += " ORDER BY device_ts DESC, id DESC LIMIT ?"
        args.append(max(1, min(int(limit), 20000)))
        with self.lock, self.connect() as conn:
            rows = conn.execute(sql, args).fetchall()
        return [self._row(r) for r in reversed(rows)]

    @staticmethod
    def _scan_match_target(
        started_ts: Optional[float],
        ended_ts: Optional[float],
        duration: Optional[float],
    ) -> Optional[float]:
        duration = _f(duration) or 0.0
        if started_ts is None and ended_ts is not None:
            started_ts = ended_ts - duration
        if ended_ts is None and started_ts is not None:
            ended_ts = started_ts + duration
        if (
            started_ts is not None
            and ended_ts is not None
            and ended_ts < started_ts
        ):
            ended_ts = started_ts + duration
        if started_ts is not None and ended_ts is not None:
            return (started_ts + ended_ts) / 2.0
        return started_ts if started_ts is not None else ended_ts

    def _match_scan_location(
        self,
        conn: sqlite3.Connection,
        *,
        started_ts: Optional[float],
        ended_ts: Optional[float],
        duration: Optional[float],
        edge_location: Optional[Dict[str, Any]] = None,
        source_filter: str = "",
    ) -> Dict[str, Any]:
        """按扫描窗口中点在中心 GPS 时序库中匹配坐标。

        插值结果是业务推断坐标，不伪造手机设备时间；device_ts/received_ts
        仍取最近的真实 GPS 样本，match_detail 保存前后样本和推断参数。
        """
        edge = edge_location if isinstance(edge_location, dict) else {}
        target_ts = self._scan_match_target(started_ts, ended_ts, duration)
        result: Dict[str, Any] = {
            "lat": None,
            "lon": None,
            "accuracy": None,
            "source": "",
            "device_ts": None,
            "received_ts": None,
            "device_id": "",
            "tracker_id": "",
            "method": "none",
            "target_ts": target_ts,
            "delta_sec": None,
            "detail": {"requested_source": source_filter or None},
        }

        if target_ts is None:
            edge_lat, edge_lon = _f(edge.get("lat")), _f(edge.get("lon"))
            edge_source = str(edge.get("source") or "")
            source_allowed = not source_filter or edge_source == source_filter
            if (
                edge_lat is not None
                and edge_lon is not None
                and source_allowed
            ):
                result.update(
                    {
                        "lat": edge_lat,
                        "lon": edge_lon,
                        "accuracy": _f(edge.get("accuracy")),
                        "source": edge_source,
                        "device_ts": _f(edge.get("ts")),
                        "received_ts": _f(edge.get("received_ts")),
                        "method": "edge_untimed",
                        "detail": {
                            "reason": "scan_window_without_clock",
                            "requested_source": source_filter or None,
                        },
                    }
                )
            elif not source_allowed:
                result["detail"]["reason"] = "source_locked_out"
            return result

        sql = """
            SELECT * FROM gps_samples
            WHERE lat IS NOT NULL AND lon IS NOT NULL
              AND device_ts IS NOT NULL
              AND device_ts BETWEEN ? AND ?
        """
        params: List[Any] = [
            target_ts - SCAN_GPS_MAX_GAP_SEC,
            target_ts + SCAN_GPS_MAX_GAP_SEC,
        ]
        # 现阶段只接入 OwnTracks；未显式锁定其他源时，扫描批次只在 owntracks 样本里匹配。
        sample_filter = source_filter or "owntracks"
        if sample_filter:
            sql += " AND source=?"
            params.append(sample_filter)
        sql += " ORDER BY device_ts ASC, id ASC"
        rows = conn.execute(sql, params).fetchall()

        grouped: Dict[str, List[sqlite3.Row]] = {}
        for row in rows:
            grouped.setdefault(str(row["source"] or "http"), []).append(row)

        best: Optional[Dict[str, Any]] = None
        for source, points in grouped.items():
            times = [float(p["device_ts"]) for p in points]
            idx = bisect_left(times, target_ts)
            before = points[idx - 1] if idx > 0 else None
            after = points[idx] if idx < len(points) else None
            during_count = 0
            if started_ts is not None and ended_ts is not None:
                during_count = sum(
                    1 for t in times if started_ts <= t <= ended_ts
                )

            candidate: Optional[Dict[str, Any]] = None
            t0 = float(before["device_ts"]) if before is not None else None
            t1 = float(after["device_ts"]) if after is not None else None

            if (
                before is not None
                and after is not None
                and t0 is not None
                and t1 is not None
                and t0 < target_ts < t1
                and 0 < (t1 - t0) <= SCAN_GPS_MAX_INTERPOLATION_SPAN_SEC
            ):
                span = t1 - t0
                frac = (target_ts - t0) / span
                nearest = before if (target_ts - t0) <= (t1 - target_ts) else after
                acc0, acc1 = _f(before["accuracy"]), _f(after["accuracy"])
                if acc0 is not None and acc1 is not None:
                    accuracy = acc0 + (acc1 - acc0) * frac
                else:
                    accuracy = acc0 if acc0 is not None else acc1
                candidate = {
                    "lat": float(before["lat"])
                    + (float(after["lat"]) - float(before["lat"])) * frac,
                    "lon": float(before["lon"])
                    + (float(after["lon"]) - float(before["lon"])) * frac,
                    "accuracy": accuracy,
                    "source": source,
                    "device_ts": float(nearest["device_ts"]),
                    "received_ts": _f(nearest["received_ts"]),
                    "device_id": str(nearest["device_id"] or ""),
                    "tracker_id": str(nearest["tracker_id"] or ""),
                    "method": "interpolated",
                    "delta_sec": min(target_ts - t0, t1 - target_ts),
                    "detail": {
                        "before_ts": t0,
                        "after_ts": t1,
                        "before_id": before["id"] if before is not None else None,
                        "after_id": after["id"] if after is not None else None,
                        "span_sec": span,
                        "fraction": frac,
                        "during_count": during_count,
                    },
                }
            else:
                nearest: Optional[sqlite3.Row] = None
                nearest_gap = SCAN_GPS_MAX_GAP_SEC + 1.0
                for point in (before, after):
                    if point is None:
                        continue
                    gap = abs(float(point["device_ts"]) - target_ts)
                    if gap < nearest_gap:
                        nearest, nearest_gap = point, gap
                if nearest is not None and nearest_gap <= SCAN_GPS_MAX_GAP_SEC:
                    ts = float(nearest["device_ts"])
                    candidate = {
                        "lat": float(nearest["lat"]),
                        "lon": float(nearest["lon"]),
                        "accuracy": _f(nearest["accuracy"]),
                        "source": source,
                        "device_ts": ts,
                        "received_ts": _f(nearest["received_ts"]),
                        "device_id": str(nearest["device_id"] or ""),
                        "tracker_id": str(nearest["tracker_id"] or ""),
                        "method": "nearest",
                        "delta_sec": abs(target_ts - ts),
                        "detail": {
                            "gps_id": nearest["id"] if nearest is not None else None,
                            "signed_target_minus_device_sec": target_ts - ts,
                            "during_count": during_count,
                        },
                    }

            if candidate is None:
                continue
            candidate["detail"].update(
                {
                    "scan_started_ts": started_ts,
                    "scan_ended_ts": ended_ts,
                    "start_delta_sec": (
                        candidate["device_ts"] - started_ts
                        if started_ts is not None and candidate["device_ts"] is not None
                        else None
                    ),
                    "end_delta_sec": (
                        candidate["device_ts"] - ended_ts
                        if ended_ts is not None and candidate["device_ts"] is not None
                        else None
                    ),
                }
            )
            rank = (
                float(candidate["delta_sec"] or 0.0),
                0 if candidate["method"] == "interpolated" else 1,
                -GPS_SOURCE_PRIORITY.get(source, 0),
                source,
            )
            if best is None or rank < best["_rank"]:
                candidate["_rank"] = rank
                best = candidate

        if best is not None:
            best.pop("_rank", None)
            result.update(best)
            return result

        edge_lat, edge_lon = _f(edge.get("lat")), _f(edge.get("lon"))
        edge_ts = _f(edge.get("ts"))
        edge_source = str(edge.get("source") or "")
        source_allowed = not source_filter or edge_source == source_filter
        edge_detail = {
            "reason": (
                "source_locked_out"
                if not source_allowed
                else "no_center_gps_within_match_window"
            ),
            "edge_source": edge_source,
            "edge_ts": edge_ts,
            "requested_source": source_filter or None,
        }
        if (
            source_allowed
            and edge_lat is not None
            and edge_lon is not None
            and edge_ts is not None
        ):
            gap = abs(target_ts - edge_ts)
            edge_detail["edge_delta_sec"] = gap
            if gap <= SCAN_GPS_MAX_GAP_SEC:
                result.update(
                    {
                        "lat": edge_lat,
                        "lon": edge_lon,
                        "accuracy": _f(edge.get("accuracy")),
                        "source": edge_source,
                        "device_ts": edge_ts,
                        "received_ts": _f(edge.get("received_ts")),
                        "device_id": str(edge.get("device_id") or ""),
                        "tracker_id": str(edge.get("tracker_id") or ""),
                        "method": "edge_snapshot",
                        "delta_sec": gap,
                    }
                )
            else:
                result["method"] = "edge_stale"
            result["detail"] = edge_detail
            return result

        result["detail"] = edge_detail
        return result

    def reconcile_scan_locations(
        self,
        *,
        limit: int = 200,
        start_ts: Optional[float] = None,
        end_ts: Optional[float] = None,
        only_retryable: bool = False,
        source_filter: str = "",
    ) -> int:
        where: List[str] = []
        args: List[Any] = []
        if only_retryable:
            where.append(
                "(lat IS NULL OR COALESCE(match_method, '') IN ('', 'none', 'edge_stale'))"
            )
        if start_ts is not None:
            where.append("COALESCE(started_ts, received_ts)>=?")
            args.append(start_ts)
        if end_ts is not None:
            where.append("COALESCE(started_ts, received_ts)<=?")
            args.append(end_ts)
        sql = "SELECT * FROM scan_batches"
        if where:
            sql += " WHERE " + " AND ".join(where)
        sql += " ORDER BY COALESCE(started_ts, received_ts) DESC LIMIT ?"
        args.append(max(1, min(int(limit), 1000)))

        updated = 0
        with self.lock, self.connect() as conn:
            rows = conn.execute(sql, args).fetchall()
            for row in rows:
                edge_location = {
                    "ts": row["gps_ts"],
                    "received_ts": row["gps_received_ts"],
                    "source": row["gps_source"],
                }
                # 旧表没有单独保存边缘 lat/lon；中心库无匹配时不能伪造坐标。
                match = self._match_scan_location(
                    conn,
                    started_ts=row["started_ts"],
                    ended_ts=row["ended_ts"],
                    duration=row["duration"],
                    edge_location=edge_location if row["gps_ts"] is not None else {},
                    source_filter=source_filter,
                )
                conn.execute(
                    """
                    UPDATE scan_batches SET
                        lat=?, lon=?, accuracy=?, match_method=?,
                        match_target_ts=?, match_delta_sec=?, match_detail=?
                    WHERE scan_id=?
                    """,
                    (
                        match["lat"],
                        match["lon"],
                        match["accuracy"],
                        match["method"],
                        match["target_ts"],
                        match["delta_sec"],
                        json.dumps(match["detail"], ensure_ascii=False, default=str),
                        row["scan_id"],
                    ),
                )
                updated += 1
        return updated

    @staticmethod
    def _probed_essids(value: Any) -> str:
        if isinstance(value, list):
            return "|".join(str(item) for item in value if item not in (None, ""))
        return str(value or "")

    def _target_event_records(self, scan: Dict[str, Any]) -> List[Dict[str, Any]]:
        """把 airodump 汇总中的 AP/STA 首末见时间拆成可匹配 GPS 的边界事件。

        airodump CSV 只保留 first seen / last seen；这里不虚构中间帧时间。
        first == last 时只生成一个 observed_once 事件，避免重复点。
        """
        records: List[Dict[str, Any]] = []

        def add(
            *,
            target_type: str,
            mac: str,
            related_bssid: str = "",
            ssid: str = "",
            probed: Any = "",
            rssi: Any = None,
            packets: Any = None,
            channel: Any = "",
            client_count: Any = None,
            first_text: Any = "",
            last_text: Any = "",
            raw: Any = None,
        ) -> None:
            first_ts = parse_local_time(first_text)
            last_ts = parse_local_time(last_text)
            if first_ts is None and last_ts is None:
                return

            if first_ts is not None and last_ts is not None and first_ts != last_ts:
                boundaries = [("first_seen", first_ts), ("last_seen", last_ts)]
            elif first_ts is not None and last_ts is not None:
                boundaries = [("observed_once", first_ts)]
            elif first_ts is not None:
                boundaries = [("first_seen", first_ts)]
            else:
                boundaries = [("last_seen", last_ts)]

            for event_kind, event_ts in boundaries:
                records.append(
                    {
                        "target_type": target_type,
                        "target_mac": str(mac or ""),
                        "related_bssid": str(related_bssid or ""),
                        "ssid": str(ssid or ""),
                        "probed_essids": self._probed_essids(probed),
                        "event_kind": event_kind,
                        "event_ts": float(event_ts),
                        "event_time": datetime.fromtimestamp(float(event_ts), SH_TZ).strftime(
                            "%Y-%m-%d %H:%M:%S"
                        ),
                        "first_seen_ts": first_ts,
                        "last_seen_ts": last_ts,
                        "span_sec": (
                            max(0.0, last_ts - first_ts)
                            if first_ts is not None and last_ts is not None
                            else None
                        ),
                        "rssi": _f(rssi),
                        "packets": _f(packets),
                        "channel": str(channel or ""),
                        "client_count": _f(client_count),
                        "raw_json": json.dumps(raw or {}, ensure_ascii=False, default=str)[:20000],
                    }
                )

        for ap in scan.get("aps") or []:
            if not isinstance(ap, dict):
                continue
            add(
                target_type="AP",
                mac=ap.get("bssid", ""),
                related_bssid=ap.get("bssid", ""),
                ssid=ap.get("essid", ""),
                rssi=ap.get("power", ap.get("last_rssi")),
                packets=ap.get("beacons"),
                channel=ap.get("channel", ""),
                client_count=ap.get("client_count"),
                first_text=ap.get("ap_first_seen"),
                last_text=ap.get("ap_last_seen"),
                raw=ap,
            )
            for sta in ap.get("clients") or []:
                if not isinstance(sta, dict):
                    continue
                add(
                    target_type="STA_ASSOCIATED",
                    mac=sta.get("mac", ""),
                    related_bssid=ap.get("bssid", "") or sta.get("bssid", ""),
                    probed=sta.get("probed_essids"),
                    rssi=sta.get("power", sta.get("last_rssi")),
                    packets=sta.get("packets"),
                    channel=ap.get("channel", ""),
                    first_text=sta.get("sta_first_seen") or sta.get("first_seen"),
                    last_text=sta.get("sta_last_seen") or sta.get("last_seen"),
                    raw=sta,
                )

        for sta in scan.get("unassociated") or []:
            if not isinstance(sta, dict):
                continue
            add(
                target_type="STA_UNASSOCIATED",
                mac=sta.get("mac", ""),
                related_bssid=sta.get("bssid") or sta.get("raw_bssid") or "",
                probed=sta.get("probed_essids"),
                rssi=sta.get("power", sta.get("last_rssi")),
                packets=sta.get("packets"),
                first_text=sta.get("sta_first_seen") or sta.get("first_seen"),
                last_text=sta.get("sta_last_seen") or sta.get("last_seen"),
                raw=sta,
            )

        return records

    def _insert_target_events(
        self,
        conn: sqlite3.Connection,
        *,
        scan_id: str,
        node_id: str,
        scan: Dict[str, Any],
        source_filter: str = "",
    ) -> int:
        records = self._target_event_records(scan)
        inserted = 0
        for event in records:
            match = self._match_scan_location(
                conn,
                started_ts=event["event_ts"],
                ended_ts=event["event_ts"],
                duration=0,
                edge_location={},
                source_filter=source_filter,
            )
            detail = match.get("detail") if isinstance(match.get("detail"), dict) else {}
            before_id = detail.get("before_id")
            after_id = detail.get("after_id")
            if before_id is None and after_id is None and detail.get("gps_id") is not None:
                before_id = detail.get("gps_id")
            conn.execute(
                """
                INSERT OR IGNORE INTO scan_target_events(
                    scan_id,node_id,target_type,target_mac,related_bssid,ssid,probed_essids,
                    event_kind,event_ts,event_time,first_seen_ts,last_seen_ts,span_sec,
                    rssi,packets,channel,client_count,lat,lon,accuracy,match_method,match_delta_sec,
                    before_gps_id,after_gps_id,gps_fraction,gps_source,detail_json,raw_json,created_ts
                ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                """,
                (
                    scan_id,
                    node_id,
                    event["target_type"],
                    event["target_mac"],
                    event["related_bssid"],
                    event["ssid"],
                    event["probed_essids"],
                    event["event_kind"],
                    event["event_ts"],
                    event["event_time"],
                    event["first_seen_ts"],
                    event["last_seen_ts"],
                    event["span_sec"],
                    event["rssi"],
                    event["packets"],
                    event["channel"],
                    event["client_count"],
                    match.get("lat"),
                    match.get("lon"),
                    match.get("accuracy"),
                    match.get("method", ""),
                    match.get("delta_sec"),
                    before_id,
                    after_id,
                    detail.get("fraction"),
                    match.get("source", ""),
                    json.dumps(detail, ensure_ascii=False, default=str),
                    event["raw_json"],
                    now_ts(),
                ),
            )
            inserted += 1
        return inserted

    def upsert_scan(
        self,
        node_id: str,
        filename: str,
        sha256: str,
        scan: Dict[str, Any],
        raw_text: str,
        *,
        size: int = 0,
        source_filter: str = "",
    ) -> Dict[str, Any]:
        scan_id = str(scan.get("scan_id") or Path(filename).stem)
        started_at = str(scan.get("started_at") or "")
        ended_at = str(scan.get("ended_at") or scan.get("timestamp") or "")
        started_ts = parse_local_time(started_at)
        ended_ts = parse_local_time(ended_at)
        duration = _f(scan.get("duration"))
        location = scan.get("location") if isinstance(scan.get("location"), dict) else {}
        with self.lock, self.connect() as conn:
            exists = conn.execute(
                "SELECT 1 FROM scan_batches WHERE scan_id=?", (scan_id,)
            ).fetchone()
            if exists:
                return {"ok": True, "scan_id": scan_id, "duplicate": True}
            match = self._match_scan_location(
                conn,
                started_ts=started_ts,
                ended_ts=ended_ts,
                duration=duration,
                edge_location=location,
                source_filter=source_filter,
            )
            conn.execute(
                """
                INSERT INTO scan_batches(
                    scan_id, node_id, filename, sha256, started_at, ended_at,
                    started_ts, ended_ts, duration, ap_count, station_count,
                    gps_ts, gps_received_ts, gps_source,
                    lat, lon, accuracy, match_method, match_target_ts,
                    match_delta_sec, match_detail, size, received_ts, raw_json
                ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                """,
                (
                    scan_id,
                    node_id,
                    filename,
                    sha256,
                    started_at,
                    ended_at,
                    started_ts,
                    ended_ts,
                    int(duration or 0),
                    int(scan.get("ap_count") or len(scan.get("aps") or []) or 0),
                    int(scan.get("station_count") or 0),
                    _f(location.get("ts")),
                    _f(location.get("received_ts")),
                    str(location.get("source") or ""),
                    match["lat"],
                    match["lon"],
                    match["accuracy"],
                    match["method"],
                    match["target_ts"],
                    match["delta_sec"],
                    json.dumps(match["detail"], ensure_ascii=False, default=str),
                    size,
                    now_ts(),
                    raw_text[:5_000_000],
                ),
            )
            target_event_count = 0
            try:
                conn.execute("SAVEPOINT target_events")
                target_event_count = self._insert_target_events(
                    conn,
                    scan_id=scan_id,
                    node_id=node_id,
                    scan=scan,
                    source_filter=source_filter,
                )
                conn.execute("RELEASE SAVEPOINT target_events")
            except Exception:
                conn.execute("ROLLBACK TO SAVEPOINT target_events")
                import traceback

                traceback.print_exc()
        return {
            "ok": True,
            "scan_id": scan_id,
            "duplicate": False,
            "match_method": match["method"],
            "target_events": target_event_count,
        }

    def list_scans(self, node_id: str = "", limit: int = 100) -> List[Dict[str, Any]]:
        limit = max(1, min(int(limit), 500))
        sql = "SELECT * FROM scan_batches"
        args: List[Any] = []
        if node_id:
            sql += " WHERE node_id=?"
            args.append(node_id)
        sql += " ORDER BY COALESCE(started_ts, received_ts) DESC LIMIT ?"
        args.append(limit)
        with self.lock, self.connect() as conn:
            rows = conn.execute(sql, args).fetchall()
        out = []
        for r in rows:
            item = self._row(r)
            item.pop("raw_json", None)
            out.append(item)
        return out

    def list_target_events(
        self,
        *,
        node_id: str = "",
        scan_id: str = "",
        target_type: str = "",
        mac: str = "",
        start_ts: Optional[float] = None,
        end_ts: Optional[float] = None,
        gps_source: str = "",
        limit: int = 20000,
    ) -> List[Dict[str, Any]]:
        """返回可直接上图的 AP/STA 首末见 GPS 事件。"""
        limit = max(1, min(int(limit), 50000))
        columns = """
            id, scan_id, node_id, target_type, target_mac, related_bssid, ssid,
            probed_essids, event_kind, event_ts, event_time, first_seen_ts,
            last_seen_ts, span_sec, rssi, packets, channel, client_count, lat, lon,
            accuracy, match_method, match_delta_sec, before_gps_id, after_gps_id,
            gps_fraction, gps_source, detail_json
        """
        where = ["lat IS NOT NULL", "lon IS NOT NULL"]
        args: List[Any] = []
        if node_id:
            where.append("node_id=?")
            args.append(node_id)
        if scan_id:
            where.append("scan_id=?")
            args.append(scan_id)
        if target_type:
            where.append("target_type=?")
            args.append(target_type)
        if mac:
            where.append("(target_mac LIKE ? OR related_bssid LIKE ? OR ssid LIKE ?)")
            keyword = f"%{mac.strip()}%"
            args.extend([keyword, keyword, keyword])
        if start_ts is not None:
            where.append("event_ts>=?")
            args.append(float(start_ts))
        if end_ts is not None:
            where.append("event_ts<=?")
            args.append(float(end_ts))
        if gps_source:
            where.append("gps_source=?")
            args.append(gps_source)

        sql = (
            f"SELECT {columns} FROM scan_target_events "
            f"WHERE {' AND '.join(where)} "
            "ORDER BY event_ts ASC, id ASC LIMIT ?"
        )
        args.append(limit)
        with self.lock, self.connect() as conn:
            rows = conn.execute(sql, args).fetchall()

        events: List[Dict[str, Any]] = []
        for row in rows:
            item = dict(row)
            detail_text = item.pop("detail_json", "") or "{}"
            try:
                item["gps_detail"] = json.loads(detail_text)
            except json.JSONDecodeError:
                item["gps_detail"] = {}
            for key in ("first_seen_ts", "last_seen_ts"):
                value = item.get(key)
                if value is not None:
                    item[key.replace("_ts", "_at")] = datetime.fromtimestamp(
                        float(value), SH_TZ
                    ).strftime("%Y-%m-%d %H:%M:%S")
            events.append(item)
        return events


def _f(v: Any) -> Optional[float]:
    try:
        if v in (None, ""):
            return None
        return float(v)
    except (TypeError, ValueError):
        return None

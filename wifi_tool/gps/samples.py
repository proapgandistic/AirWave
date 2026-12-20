"""全来源 GPS 样本时序库。

状态 JSON 只保存每个来源的最新值；本模块把每次有效坐标追加到 SQLite，
同时保留设备定位时间（GPS tst/ts）和服务端接收时间，便于断网补传、
按时间关联扫描数据、去重和后续回放。
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional


def _num(v: Any) -> Optional[float]:
    try:
        if v in (None, ""):
            return None
        return float(v)
    except (TypeError, ValueError):
        return None


def sample_dedupe_key(
    *,
    source: str,
    device_id: str = "",
    tracker_id: str = "",
    device_ts: Optional[float],
    lat: float,
    lon: float,
    accuracy: Any = None,
    trigger: str = "",
    monitoring_mode: Any = None,
) -> str:
    """生成重试安全的自然唯一键；不包含服务端接收时间和 remote IP。"""
    payload = {
        "source": str(source or "http")[:32],
        "device_id": str(device_id or "")[:128],
        "tracker_id": str(tracker_id or "")[:64],
        "device_ts": round(float(device_ts), 3) if device_ts is not None else None,
        "lat": round(float(lat), 8),
        "lon": round(float(lon), 8),
        "accuracy": round(float(accuracy), 2) if _num(accuracy) is not None else None,
        "trigger": str(trigger or "")[:16],
        "monitoring_mode": _num(monitoring_mode),
    }
    raw = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


class SampleStore:
    def __init__(self, library_dir: Path | str, lock: Optional[threading.RLock] = None):
        self.library_dir = Path(library_dir)
        self.library_dir.mkdir(parents=True, exist_ok=True)
        self.db_path = self.library_dir / "location_samples.db"
        self.lock = lock or threading.RLock()
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=10, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with self.lock, self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS location_samples (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    dedupe_key TEXT NOT NULL UNIQUE,
                    source TEXT NOT NULL,
                    device_id TEXT NOT NULL DEFAULT '',
                    tracker_id TEXT NOT NULL DEFAULT '',
                    device_ts REAL,
                    received_ts REAL NOT NULL,
                    server_at TEXT NOT NULL,
                    lat REAL NOT NULL,
                    lon REAL NOT NULL,
                    alt REAL,
                    accuracy REAL,
                    trigger TEXT NOT NULL DEFAULT '',
                    monitoring_mode REAL,
                    remote TEXT NOT NULL DEFAULT '',
                    is_backfill INTEGER NOT NULL DEFAULT 0,
                    ingest_delay_sec REAL,
                    payload_hash TEXT NOT NULL DEFAULT '',
                    raw_json TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_location_samples_device_ts "
                "ON location_samples(device_ts)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_location_samples_received_ts "
                "ON location_samples(received_ts)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_location_samples_source_device_ts "
                "ON location_samples(source, device_ts)"
            )

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> Dict[str, Any]:
        item = dict(row)
        item["is_backfill"] = bool(item.get("is_backfill"))
        raw = item.pop("raw_json", "") or ""
        if raw:
            try:
                item["raw"] = json.loads(raw)
            except json.JSONDecodeError:
                item["raw"] = None
        return item

    def insert_sample(
        self,
        *,
        loc: Dict[str, Any],
        received_ts: float,
        device_ts: float,
        identity: Optional[Dict[str, str]] = None,
        remote: str = "",
        is_backfill: bool = False,
        ingest_delay_sec: Optional[float] = None,
        raw_data: Any = None,
    ) -> Dict[str, Any]:
        """插入一个样本；相同自然键的重试包返回 duplicate=True。"""
        identity = identity or {}
        source = str(loc.get("source") or "http")[:32]
        dedupe_key = sample_dedupe_key(
            source=source,
            device_id=identity.get("device_id", ""),
            tracker_id=identity.get("tracker_id", ""),
            device_ts=device_ts,
            lat=float(loc["lat"]),
            lon=float(loc["lon"]),
            accuracy=loc.get("accuracy"),
            trigger=str(loc.get("trigger") or ""),
            monitoring_mode=loc.get("monitoring_mode"),
        )
        payload_hash = ""
        raw_json = ""
        if raw_data is not None:
            try:
                raw_json = json.dumps(raw_data, ensure_ascii=False, default=str)[:1_000_000]
                payload_hash = hashlib.sha256(raw_json.encode("utf-8")).hexdigest()
            except (TypeError, ValueError):
                raw_json = ""

        server_at = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(received_ts))
        delay = None if ingest_delay_sec is None else float(ingest_delay_sec)
        with self.lock, self._connect() as conn:
            cur = conn.execute(
                """
                INSERT OR IGNORE INTO location_samples (
                    dedupe_key, source, device_id, tracker_id,
                    device_ts, received_ts, server_at,
                    lat, lon, alt, accuracy, trigger, monitoring_mode,
                    remote, is_backfill, ingest_delay_sec,
                    payload_hash, raw_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    dedupe_key,
                    source,
                    identity.get("device_id", "")[:128],
                    identity.get("tracker_id", "")[:64],
                    device_ts,
                    received_ts,
                    server_at,
                    float(loc["lat"]),
                    float(loc["lon"]),
                    _num(loc.get("alt")),
                    _num(loc.get("accuracy")),
                    str(loc.get("trigger") or "")[:16],
                    _num(loc.get("monitoring_mode")),
                    str(remote or "")[:128],
                    1 if is_backfill else 0,
                    delay,
                    payload_hash,
                    raw_json,
                    server_at,
                ),
            )
            inserted = cur.rowcount == 1
            sample_id = cur.lastrowid if inserted else None

        return {
            "id": sample_id,
            "dedupe_key": dedupe_key,
            "inserted": inserted,
            "duplicate": not inserted,
            "device_ts": device_ts,
            "received_ts": received_ts,
            "is_backfill": is_backfill,
            "ingest_delay_sec": delay,
        }

    def query(
        self,
        *,
        start_ts: Optional[float] = None,
        end_ts: Optional[float] = None,
        source: str = "",
        limit: int = 500,
        order: str = "asc",
    ) -> List[Dict[str, Any]]:
        limit = max(1, min(int(limit or 500), 2000))
        direction = "DESC" if str(order).lower() == "desc" else "ASC"
        where = []
        args: List[Any] = []
        if start_ts is not None:
            where.append("device_ts >= ?")
            args.append(float(start_ts))
        if end_ts is not None:
            where.append("device_ts <= ?")
            args.append(float(end_ts))
        if source:
            where.append("source = ?")
            args.append(str(source)[:32])
        sql = "SELECT * FROM location_samples"
        if where:
            sql += " WHERE " + " AND ".join(where)
        sql += f" ORDER BY device_ts {direction}, id {direction} LIMIT ?"
        args.append(limit)
        with self.lock, self._connect() as conn:
            rows = conn.execute(sql, args).fetchall()
        return [self._row_to_dict(r) for r in rows]

    def count(self) -> int:
        with self.lock, self._connect() as conn:
            return int(conn.execute("SELECT COUNT(*) FROM location_samples").fetchone()[0])

    def _legacy_import_state_path(self, path: Path) -> Path:
        return self.library_dir / f".{path.name}.import_state.json"

    def _read_legacy_import_offset(self, path: Path, st: os.stat_result) -> int:
        state_path = self._legacy_import_state_path(path)
        try:
            state = json.loads(state_path.read_text(encoding="utf-8"))
            offset = int(state.get("committed_offset") or 0)
            same_file = (
                str(path.resolve()) == str(state.get("path") or "")
                and int(state.get("inode", -1)) == int(st.st_ino)
                and 0 <= offset <= st.st_size
            )
            return offset if same_file else 0
        except (OSError, ValueError, TypeError, json.JSONDecodeError):
            return 0

    def _write_legacy_import_offset(
        self, path: Path, st: os.stat_result, offset: int
    ) -> None:
        state_path = self._legacy_import_state_path(path)
        tmp_path = state_path.with_suffix(state_path.suffix + ".tmp")
        payload = {
            "path": str(path.resolve()),
            "inode": st.st_ino,
            "size": st.st_size,
            "mtime_ns": st.st_mtime_ns,
            "committed_offset": offset,
            "updated_ts": time.time(),
        }
        tmp_path.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
        tmp_path.replace(state_path)

    def import_legacy_events(self, event_file: Path | str) -> Dict[str, int]:
        """把旧 location_events.jsonl 中的位置事件幂等导入时序库。

        JSONL 只追加；用已提交字节偏移做增量游标，避免每次启动都对数万条
        已去重事件重新计算 hash 和写库。游标只在行尾推进，崩溃时最多重放
        最后一个检查点之后的完整行，dedupe_key 保证幂等。
        """
        path = Path(event_file)
        stats = {"seen": 0, "inserted": 0, "duplicate": 0, "skipped": 0}
        if not path.exists():
            return stats

        st = path.stat()
        offset = self._read_legacy_import_offset(path, st)
        last_checkpoint = offset

        with self.lock, path.open("rb") as f:
            if offset:
                f.seek(offset)
            line_start = f.tell()
            for raw_line in f:
                # 文件末尾尚未写完的半行不处理，也不推进游标。
                if not raw_line.endswith(b"\n"):
                    break

                line = raw_line.decode("utf-8", errors="replace").strip()
                line_end = line_start + len(raw_line)
                line_start = line_end
                if not line:
                    offset = line_end
                    continue
                try:
                    event = json.loads(line)
                except json.JSONDecodeError:
                    stats["skipped"] += 1
                    offset = line_end
                    continue
                if not isinstance(event, dict) or event.get("kind") != "location":
                    offset = line_end
                    continue
                if event.get("lat") is None or event.get("lon") is None:
                    stats["skipped"] += 1
                    offset = line_end
                    continue

                stats["seen"] += 1
                at_text = str(event.get("at") or "")
                try:
                    received_ts = time.mktime(
                        time.strptime(at_text, "%Y-%m-%d %H:%M:%S")
                    )
                except (ValueError, OverflowError):
                    received_ts = _num(event.get("received_ts")) or time.time()

                device_ts = _num(event.get("ts")) or received_ts
                delay = received_ts - device_ts
                result = self.insert_sample(
                    loc={
                        "source": event.get("source") or "http",
                        "lat": event["lat"],
                        "lon": event["lon"],
                        "accuracy": event.get("accuracy"),
                        "trigger": event.get("trigger"),
                        "monitoring_mode": event.get("monitoring_mode"),
                    },
                    received_ts=received_ts,
                    device_ts=device_ts,
                    identity={
                        "device_id": event.get("device_id") or "",
                        "tracker_id": event.get("tracker_id") or "",
                    },
                    remote=str(event.get("remote") or ""),
                    is_backfill=delay > 900,
                    ingest_delay_sec=delay,
                    raw_data=event,
                )
                if result["inserted"]:
                    stats["inserted"] += 1
                else:
                    stats["duplicate"] += 1

                offset = line_end
                if offset - last_checkpoint >= 1_000_000:
                    self._write_legacy_import_offset(path, st, offset)
                    last_checkpoint = offset

        self._write_legacy_import_offset(path, path.stat(), offset)
        return stats

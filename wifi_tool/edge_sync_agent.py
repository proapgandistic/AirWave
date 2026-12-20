#!/usr/bin/env python3
"""AirWave Pi 边缘同步 agent。

职责：
- 从本地 location_samples.db 按 SQLite 自增 id 增量推送 GPS 样本；
- 上传已完成的扫描批次 JSON；
- 周期上报节点、NTP、待传队列和 LAN/WAN 中心连通状态；
- 所有游标/上传记录落本地 JSON，重启后续传。

只依赖 Python 标准库，Pi 上使用 python3 edge_sync_agent.py 运行。
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sqlite3
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional

AGENT_VERSION = "edge-sync-1.2"
GPS_BATCH = 500
SCAN_SUFFIX = ".json"
EXCLUDE_MARKERS = (".live.json", ".tmp")
MAX_SCAN_BYTES = 96 * 1024 * 1024
DEFAULT_WAN_CENTER_URL = os.environ.get("AIRWAVE_CENTER_WAN_URL", "")
DEFAULT_LAN_CENTER_URL = os.environ.get("AIRWAVE_CENTER_LAN_URL", "")


def now_ts() -> float:
    return time.time()


def atomic_write_json(path: Path, data: Dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(tmp, path)


def load_json(path: Path, default: Dict[str, Any]) -> Dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(value, dict):
            merged = dict(default)
            merged.update(value)
            return merged
    except (OSError, json.JSONDecodeError):
        pass
    return dict(default)


class EdgeAgent:
    def __init__(self, config_path: Path):
        self.config_path = config_path
        config_dir = config_path.resolve().parent
        # 正式配置位于 <app>/library/edge_sync.json；相对路径以应用根目录为准。
        base_dir = config_dir.parent if config_dir.name == "library" else config_dir
        self.config = load_json(config_path, self.default_config())
        self._normalize_endpoint_config()
        self.base_dir = base_dir
        self.library_dir = self._resolve(self.config.get("library_dir", "library"))
        self.scan_dir = self._resolve(self.config.get("scan_dir", "scans"))
        self.state_path = self._resolve(self.config.get("state_file", "library/edge_sync_state.json"))
        self.status_path = self._resolve(self.config.get("status_file", "library/edge_sync_status.json"))
        self.location_cache_path = self._resolve(
            self.config.get("location_cache_file", "library/center_location_cache.json")
        )
        self.gps_db = self.library_dir / "location_samples.db"
        self.state = load_json(
            self.state_path,
            {"gps_cursor": 0, "uploaded_scans": {}, "total_gps_sent": 0, "total_scans_sent": 0},
        )
        self.status: Dict[str, Any] = {
            "agent_version": AGENT_VERSION,
            "running": True,
            "last_attempt_ts": None,
            "last_success_ts": None,
            "last_error": "",
            "last_error_ts": None,
            "active_endpoint": "",
            "gps_cursor": int(self.state.get("gps_cursor") or 0),
            "gps_max_id": None,
            "gps_pending": None,
            "gps_last_batch": None,
            "scans_pending": None,
            "scans_uploaded_total": int(self.state.get("total_scans_sent") or 0),
            "center_lan_url": self.config.get("center_lan_url", ""),
            "center_wan_url": self.config.get("center_wan_url", ""),
            "clock_synced": self.ntp_synced(),
        }

    @staticmethod
    def default_config() -> Dict[str, Any]:
        return {
            "node_id": "pi-unknown",
            "name": "AirWave Edge",
            "token": "",
            "interval_sec": 10,
            "library_dir": "library",
            "scan_dir": "scans",
            "state_file": "library/edge_sync_state.json",
            "status_file": "library/edge_sync_status.json",
            "center_lan_url": DEFAULT_LAN_CENTER_URL,
            "center_wan_url": DEFAULT_WAN_CENTER_URL,
            "endpoints": [
                {"name": "lan", "url": DEFAULT_LAN_CENTER_URL},
                {"name": "wan", "url": DEFAULT_WAN_CENTER_URL},
            ],
        }

    def _normalize_endpoint_config(self) -> None:
        """旧 Pi 配置里 WAN URL 可能为空；外场启动时补成中心 TLS 入口。"""
        if not str(self.config.get("center_lan_url") or "").strip():
            self.config["center_lan_url"] = DEFAULT_LAN_CENTER_URL
        if not str(self.config.get("center_wan_url") or "").strip():
            self.config["center_wan_url"] = DEFAULT_WAN_CENTER_URL

        endpoints = self.config.get("endpoints")
        if not isinstance(endpoints, list):
            endpoints = []
        normalized: List[Dict[str, str]] = []
        found = set()
        for ep in endpoints:
            if not isinstance(ep, dict):
                continue
            name = str(ep.get("name") or "").strip()
            if name not in {"lan", "wan"} or name in found:
                continue
            url = str(ep.get("url") or "").strip()
            if not url:
                url = (
                    self.config["center_lan_url"]
                    if name == "lan"
                    else self.config["center_wan_url"]
                )
            normalized.append({"name": name, "url": url})
            found.add(name)
        if "lan" not in found:
            normalized.insert(0, {"name": "lan", "url": self.config["center_lan_url"]})
        if "wan" not in found:
            normalized.append({"name": "wan", "url": self.config["center_wan_url"]})
        self.config["endpoints"] = normalized

    def _resolve(self, value: str) -> Path:
        p = Path(str(value))
        return p if p.is_absolute() else self.base_dir / p

    def save_state(self) -> None:
        atomic_write_json(self.state_path, self.state)

    def write_status(self) -> None:
        self.status["gps_cursor"] = int(self.state.get("gps_cursor") or 0)
        self.status["scans_uploaded_total"] = int(self.state.get("total_scans_sent") or 0)
        self.status["updated_ts"] = now_ts()
        atomic_write_json(self.status_path, self.status)

    def ntp_synced(self) -> Optional[bool]:
        try:
            r = subprocess.run(
                ["timedatectl", "show", "-p", "NTPSynchronized", "--value"],
                capture_output=True,
                text=True,
                timeout=4,
            )
            text = (r.stdout or "").strip().lower()
            if text in ("yes", "1", "true"):
                return True
            if text in ("no", "0", "false"):
                return False
        except Exception:
            pass
        return None

    def http_json(
        self,
        method: str,
        url: str,
        *,
        body: Optional[Dict[str, Any]] = None,
        timeout: float = 12,
        auth: bool = True,
    ) -> Dict[str, Any]:
        data = None
        headers = {"Accept": "application/json"}
        if body is not None:
            data = json.dumps(body, ensure_ascii=False, default=str).encode("utf-8")
            headers["Content-Type"] = "application/json"
        if auth and self.config.get("token"):
            headers["X-Edge-Token"] = str(self.config["token"])
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read().decode("utf-8", errors="replace")
                return json.loads(raw) if raw else {"ok": True}
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")[:500]
            raise RuntimeError(f"HTTP {exc.code}: {detail}") from exc

    def probe_endpoints(self) -> Optional[Dict[str, str]]:
        endpoints = self.config.get("endpoints") or []
        result: Dict[str, Dict[str, Any]] = {}
        active = None
        for ep in endpoints:
            name = str(ep.get("name") or "url")
            url = str(ep.get("url") or "").strip().rstrip("/")
            if not url:
                result[name] = {"state": "disabled", "ok": False, "latency_ms": None, "last_error": ""}
                continue
            started = now_ts()
            try:
                health = self.http_json("GET", url + "/api/health", timeout=3, auth=False)
                if not health.get("ok"):
                    raise RuntimeError("health bad response")
                latency = round((now_ts() - started) * 1000, 1)
                item = {"state": "ok", "ok": True, "latency_ms": latency, "last_error": "", "url": url}
                result[name] = item
                if active is None:
                    active = {"name": name, "url": url}
            except Exception as exc:
                result[name] = {
                    "state": "error",
                    "ok": False,
                    "latency_ms": None,
                    "last_error": str(exc)[:240],
                    "url": url,
                }
        self.status["lan"] = result.get("lan", {"state": "unknown", "ok": False})
        self.status["wan"] = result.get("wan", {"state": "unknown", "ok": False})
        self.status["active_endpoint"] = active["name"] if active else ""
        return active

    def gps_max_id(self) -> Optional[int]:
        if not self.gps_db.exists():
            return None
        with sqlite3.connect(f"file:{self.gps_db}?mode=ro", uri=True, timeout=10) as conn:
            row = conn.execute("SELECT MAX(id) FROM location_samples").fetchone()
        return int(row[0]) if row and row[0] is not None else 0

    def sync_gps(self, base_url: str) -> None:
        if not self.gps_db.exists():
            self.status["gps_pending"] = None
            return
        cursor = int(self.state.get("gps_cursor") or 0)
        max_seen = cursor
        sent = 0
        last_result = None
        with sqlite3.connect(f"file:{self.gps_db}?mode=ro", uri=True, timeout=10) as conn:
            conn.row_factory = sqlite3.Row
            while True:
                rows = conn.execute(
                    "SELECT * FROM location_samples WHERE id > ? ORDER BY id ASC LIMIT ?",
                    (cursor, GPS_BATCH),
                ).fetchall()
                if not rows:
                    break
                samples = [dict(r) for r in rows]
                batch_max = max(int(s["id"]) for s in samples)
                resp = self.http_json(
                    "POST",
                    base_url + "/api/edge/gps/batch",
                    body={
                        "node_id": self.config["node_id"],
                        "name": self.config.get("name", ""),
                        "samples": samples,
                    },
                    timeout=30,
                )
                center_max = int(resp.get("max_edge_id") or batch_max)
                cursor = max(cursor, batch_max, center_max)
                max_seen = cursor
                sent += len(samples)
                last_result = {
                    "sent": len(samples),
                    "accepted": resp.get("accepted"),
                    "duplicates": resp.get("duplicates"),
                    "cursor": cursor,
                }
                self.state["gps_cursor"] = cursor
                self.state["total_gps_sent"] = int(self.state.get("total_gps_sent") or 0) + len(samples)
                self.save_state()
                if len(rows) < GPS_BATCH:
                    break
        db_max = self.gps_max_id()
        self.status["gps_max_id"] = db_max
        self.status["gps_cursor"] = cursor
        self.status["gps_pending"] = max(0, (db_max or cursor) - cursor)
        if last_result:
            self.status["gps_last_batch"] = last_result

    def scan_candidates(self) -> List[Path]:
        if not self.scan_dir.exists():
            return []
        files = []
        for p in self.scan_dir.glob("scan_*.json"):
            name = p.name.lower()
            if any(marker in name for marker in EXCLUDE_MARKERS):
                continue
            try:
                st = p.stat()
            except OSError:
                continue
            if st.st_size <= 0 or st.st_size > MAX_SCAN_BYTES:
                continue
            # 避免上传正在原子替换前/最终写入中的文件。
            if now_ts() - st.st_mtime < 3:
                continue
            files.append(p)
        return sorted(files, key=lambda x: x.stat().st_mtime)

    def file_sha256(self, path: Path) -> str:
        h = hashlib.sha256()
        with path.open("rb") as f:
            for chunk in iter(lambda: f.read(1024 * 1024), b""):
                h.update(chunk)
        return h.hexdigest()

    def sync_one_scan(self, base_url: str, path: Path) -> bool:
        stat = path.stat()
        key = path.name
        uploaded = self.state.setdefault("uploaded_scans", {})
        marker = uploaded.get(key) or {}
        if (
            marker.get("size") == stat.st_size
            and marker.get("mtime_ns") == stat.st_mtime_ns
            and marker.get("sha256")
        ):
            return True

        raw = path.read_text(encoding="utf-8", errors="replace")
        scan = json.loads(raw)
        sha = self.file_sha256(path)
        resp = self.http_json(
            "POST",
            base_url + "/api/edge/scans",
            body={
                "node_id": self.config["node_id"],
                "filename": key,
                "sha256": sha,
                "scan": scan,
            },
            timeout=60,
        )
        uploaded[key] = {
            "sha256": sha,
            "size": stat.st_size,
            "mtime_ns": stat.st_mtime_ns,
            "scan_id": resp.get("scan_id"),
            "uploaded_ts": now_ts(),
            "duplicate": bool(resp.get("duplicate")),
        }
        self.state["total_scans_sent"] = int(self.state.get("total_scans_sent") or 0) + 1
        self.save_state()
        return True

    def sync_scans(self, base_url: str) -> None:
        candidates = self.scan_candidates()
        uploaded = self.state.get("uploaded_scans") or {}
        pending = 0
        for p in candidates:
            marker = uploaded.get(p.name) or {}
            st = p.stat()
            done = (
                marker.get("size") == st.st_size
                and marker.get("mtime_ns") == st.st_mtime_ns
                and marker.get("sha256")
            )
            if not done:
                pending += 1
        self.status["scans_pending"] = pending
        self.status["scans_total_files"] = len(candidates)

        # 常规扫描文件很小；每轮最多补传 8 个，避免历史积压长期占用队列。
        uploaded_this_round = 0
        for p in candidates:
            marker = uploaded.get(p.name) or {}
            st = p.stat()
            done = (
                marker.get("size") == st.st_size
                and marker.get("mtime_ns") == st.st_mtime_ns
                and marker.get("sha256")
            )
            if done:
                continue
            self.sync_one_scan(base_url, p)
            uploaded_this_round += 1
            pending = max(0, pending - 1)
            self.status["scans_pending"] = pending
            self.status["last_scan_file"] = p.name
            if uploaded_this_round >= 8:
                break

    def fetch_center_location(self, base_url: str) -> None:
        """拉取 FTW 当前激活坐标，供 Pi 页面和扫描落库在本地缓存中读取。"""
        try:
            loc = self.http_json("GET", base_url + "/api/location", timeout=8)
            if loc.get("lat") is None or loc.get("lon") is None:
                raise RuntimeError("center location missing coordinates")
            fetched_ts = now_ts()
            atomic_write_json(
                self.location_cache_path,
                {"fetched_ts": fetched_ts, "node_id": self.config["node_id"], "location": loc},
            )
            self.status["center_location_device_ts"] = loc.get("ts")
            self.status["center_location_fetched_ts"] = fetched_ts
            self.status["center_location_source"] = loc.get("active_source") or loc.get("source")
            self.status["center_location_error"] = ""
        except Exception as exc:
            # 中心暂时不可达时保留旧缓存，不能影响 GPS/扫描补传主流程。
            self.status["center_location_error"] = str(exc)[:240]

    def report_status(self, base_url: Optional[str]) -> None:
        self.status["clock_synced"] = self.ntp_synced()
        self.status["pid"] = os.getpid()
        if base_url:
            self.http_json(
                "POST",
                base_url + "/api/edge/status",
                body={
                    "node_id": self.config["node_id"],
                    "name": self.config.get("name", ""),
                    "lan_url": self.config.get("center_lan_url", ""),
                    "wan_url": self.config.get("center_wan_url", ""),
                    "status": self.status,
                },
                timeout=10,
            )

    def run_once(self) -> None:
        self.status["last_attempt_ts"] = now_ts()
        active = self.probe_endpoints()
        if not active:
            raise RuntimeError("所有中心端点不可达")
        base_url = active["url"]
        self.sync_gps(base_url)
        self.sync_scans(base_url)
        self.fetch_center_location(base_url)
        self.report_status(base_url)
        self.status["last_success_ts"] = now_ts()
        self.status["last_error"] = ""
        self.status["last_error_ts"] = None

    def run_forever(self) -> None:
        interval = max(3, int(self.config.get("interval_sec") or 10))
        while True:
            try:
                self.run_once()
            except Exception as exc:
                self.status["last_error"] = str(exc)[:500]
                self.status["last_error_ts"] = now_ts()
                # 中心不可达时也尝试上报本地状态文件；下一轮继续。
                try:
                    self.write_status()
                except Exception:
                    pass
            try:
                self.write_status()
            except Exception:
                pass
            time.sleep(interval)


def main() -> int:
    parser = argparse.ArgumentParser(description="AirWave edge sync agent")
    parser.add_argument(
        "--config",
        default=str(Path(__file__).resolve().parent / "library" / "edge_sync.json"),
    )
    parser.add_argument("--once", action="store_true", help="只执行一个同步周期")
    args = parser.parse_args()

    agent = EdgeAgent(Path(args.config))
    if args.once:
        agent.run_once()
        agent.write_status()
        print(json.dumps({"ok": True, "status": agent.status}, ensure_ascii=False))
        return 0
    agent.run_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

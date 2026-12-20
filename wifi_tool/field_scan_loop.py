#!/usr/bin/env python3
"""Continuous finite AP/STA scan batches for field collection.

Each batch is finalized as scan_*.json so edge_sync_agent can upload it.
The scan engine and JSON schema are reused from main.py.
"""

from __future__ import annotations

import glob
import shutil
import signal
import sys
import time
import traceback
from datetime import datetime
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(BASE_DIR))

import main  # noqa: E402

DURATION_SEC = int(__import__("os").environ.get("AIRWAVE_SCAN_DURATION", "45"))
ARCHIVE_DIR = BASE_DIR / "pcap_archive"
STAGED_CAP_GLOBS = ("/tmp/wifiscan_bg-*.cap", "/tmp/wifiscan_a-*.cap", "/tmp/wifiscan_tool-*.cap")
_stop_requested = False


def _request_stop(signum, frame) -> None:  # noqa: ANN001
    global _stop_requested
    _stop_requested = True
    try:
        main.scan_stop_flag = True
    except Exception:
        pass


def archive_round_pcaps(batch_started: float) -> int:
    """把本轮 airodump 留下的 /tmp 抓包复制到持久归档目录。

    下一轮扫描会清理 /tmp/wifiscan_* 残留；这里在清理前复制本轮 bg/a/tool 包。
    归档失败只记录日志，不中断扫描循环。
    """
    batch_dir = ARCHIVE_DIR / datetime.fromtimestamp(batch_started).strftime("%Y%m%d_%H%M%S")
    copied = 0
    for pattern in STAGED_CAP_GLOBS:
        for src in glob.glob(pattern):
            try:
                dst = batch_dir / Path(src).name
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src, dst)
                copied += 1
            except Exception as exc:
                print(f"pcap archive failed {src}: {exc}", flush=True)
    return copied


def main_loop() -> int:
    signal.signal(signal.SIGTERM, _request_stop)
    signal.signal(signal.SIGINT, _request_stop)

    print(
        f"field scan loop starting: duration={DURATION_SEC}s, dir={BASE_DIR}",
        flush=True,
    )

    while not _stop_requested:
        started = time.time()
        try:
            main.run_scan(duration=DURATION_SEC, continuous=False)
            status = ""
            try:
                with main.state_lock:
                    status = str(main.scan_state.get("status") or "")
            except Exception:
                pass
            archived = archive_round_pcaps(started)
            print(
                f"field scan batch finished in {time.time() - started:.1f}s status={status} archived_pcaps={archived}",
                flush=True,
            )
        except Exception:
            print("field scan batch exception:", flush=True)
            traceback.print_exc()

        if _stop_requested:
            break

        # Immediate failures such as missing monitor mode should not spin.
        elapsed = time.time() - started
        time.sleep(5 if elapsed < 10 else 1)

    print("field scan loop stopped", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main_loop())

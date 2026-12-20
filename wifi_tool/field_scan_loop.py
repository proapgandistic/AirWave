#!/usr/bin/env python3
"""Continuous finite AP/STA scan batches for field collection.

Each batch is finalized as scan_*.json so edge_sync_agent can upload it.
The scan engine and JSON schema are reused from main.py.
"""

from __future__ import annotations

import signal
import sys
import time
import traceback
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(BASE_DIR))

import main  # noqa: E402

DURATION_SEC = int(__import__("os").environ.get("AIRWAVE_SCAN_DURATION", "45"))
_stop_requested = False


def _request_stop(signum, frame) -> None:  # noqa: ANN001
    global _stop_requested
    _stop_requested = True
    try:
        main.scan_stop_flag = True
    except Exception:
        pass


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
            print(
                f"field scan batch finished in {time.time() - started:.1f}s status={status}",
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

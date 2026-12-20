#!/usr/bin/env python3
"""F05/F06 PHY 带宽测试。

对 monitor 接口依次切换到 HT20 / HT40 / VHT20 / VHT40 / VHT80，
读回 iw 实际 width / center frequency，再发一轮固定数量的 Probe Request，
记录 frames/s、raw Mbps 与发送错误，作为射频宽度和发射链路的直接证据。

注意：这是发射侧基线，不是端到端 TCP 吞吐。真实 VHT 吞吐需要
AP+STA 关联后跑 iperf3，本脚本只验证 monitor 的射频配置和 raw 注入。
"""

import argparse
import json
import os
import re
import socket
import struct
import subprocess
import sys
import time

MODES = [
    {"key": "HT20", "label": "HT20", "iw": "HT20", "expect": 20},
    {"key": "HT40", "label": "HT40+", "iw": "HT40+", "expect": 40},
    {"key": "VHT20", "label": "VHT20", "iw": "HT20", "expect": 20},
    {"key": "VHT40", "label": "VHT40", "iw": "HT40+", "expect": 40},
    {"key": "VHT80", "label": "VHT80", "iw": "80MHZ", "expect": 80},
]

def _run(cmd, timeout=10):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return r.returncode, (r.stdout or "").strip(), (r.stderr or "").strip()
    except Exception as exc:
        return 127, "", str(exc)

def _iw_prefix():
    return [] if os.geteuid() == 0 else ["sudo", "-n"]

def iw(*args):
    return _run(_iw_prefix() + ["iw"] + list(args), timeout=12)

def set_channel(iface, channel, width):
    return iw("dev", iface, "set", "channel", str(channel), width)

def iface_info(iface):
    rc, out, err = iw("dev", iface, "info")
    if rc != 0:
        return None, (err or out or "iw dev info 失败")[:200]
    m = re.search(r"channel\s+(\d+)\s+\(([0-9.]+)\s+MHz\),\s+width:\s+(\d+)\s+MHz", out)
    if not m:
        return None, "无法解析 iw dev info"
    ch = int(m.group(1))
    freq = float(m.group(2))
    width = int(m.group(3))
    centers = [int(x) for x in re.findall(r"center\d?:\s+(\d+)\s+MHz", out)]
    return {"channel": ch, "frequency_mhz": freq, "width_mhz": width,
            "center1_mhz": centers[0] if centers else None,
            "center2_mhz": centers[1] if len(centers) > 1 else None}, ""

def ht40_arg(channel):
    if 1 <= channel <= 7:
        return "HT40+"
    if 8 <= channel <= 13:
        return "HT40-"
    if channel == 165:
        return "HT40-"
    return "HT40+"

def probe_frame():
    """Radiotap + 802.11 Probe Request（空 SSID，广播）。"""
    src = bytes.fromhex("020000000001")
    frame = (b"\x40\x00" + b"\x00\x00" + b"\xff" * 6 + src + b"\xff" * 6 +
             b"\x00\x00" + b"\x00\x00")
    radiotap = struct.pack("<BBHI", 0, 0, 8, 0)
    return radiotap + frame

def send_burst(iface, frames):
    frame = probe_frame()
    sent = 0
    errors = 0
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
    try:
        sock.bind((iface, 0))
        t0 = time.perf_counter()
        for _ in range(frames):
            try:
                if sock.send(frame) == len(frame):
                    sent += 1
                else:
                    errors += 1
            except Exception:
                errors += 1
        elapsed = max(1e-6, time.perf_counter() - t0)
    finally:
        sock.close()
    return {"frames_requested": frames, "sent": sent, "errors": errors,
            "elapsed_ms": round(elapsed * 1000, 2),
            "pps": round(sent / elapsed, 1),
            "raw_mbps": round(sent * len(frame) * 8 / elapsed / 1e6, 2),
            "frame_bytes": len(frame)}

def write_progress(path, payload):
    if not path:
        return
    try:
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(payload, f, ensure_ascii=False)
        os.replace(tmp, path)
    except Exception:
        pass

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--iface", default="wlan1mon")
    ap.add_argument("--channel", type=int, default=36)
    ap.add_argument("--frames", type=int, default=300)
    ap.add_argument("--progress", default="")
    args = ap.parse_args()

    channel = max(1, min(196, int(args.channel)))
    frames = max(50, min(2000, int(args.frames)))
    if not os.path.exists(f"/sys/class/net/{args.iface}"):
        print(json.dumps({"ok": False, "error": f"接口 {args.iface} 不存在",
                          "results": []}, ensure_ascii=False))
        return 1

    original, err = iface_info(args.iface)
    if not original:
        print(json.dumps({"ok": False, "error": err, "results": []}, ensure_ascii=False))
        return 1

    results = []
    started = time.time()
    payload = {"status": "running", "iface": args.iface, "channel": channel,
               "frames": frames, "original": original, "results": results,
               "current": "", "error": "", "started_at": started}
    write_progress(args.progress, payload)
    print(json.dumps({"progress": True, "current": "", "results": []}, ensure_ascii=False))

    for idx, mode in enumerate(MODES, 1):
        iw_width = mode["iw"]
        if mode["key"] in ("HT40", "VHT40"):
            iw_width = ht40_arg(channel)
        item = {"key": mode["key"], "label": mode["label"], "requested_width": mode["expect"],
                "iw_arg": iw_width, "status": "pending", "error": ""}
        rc, out, set_err = set_channel(args.iface, channel, iw_width)
        if rc != 0:
            item["status"] = "error"
            item["error"] = (set_err or out or "设置信道宽度失败")[:200]
            results.append(item)
            payload["results"] = results
            payload["current"] = mode["label"]
            write_progress(args.progress, payload)
            continue

        info, info_err = iface_info(args.iface)
        if not info:
            item["status"] = "error"
            item["error"] = info_err
            results.append(item)
            payload["results"] = results
            write_progress(args.progress, payload)
            continue

        item.update({"actual_channel": info["channel"],
                     "actual_width_mhz": info["width_mhz"],
                     "center1_mhz": info["center1_mhz"],
                     "center2_mhz": info["center2_mhz"],
                     "frequency_mhz": info["frequency_mhz"],
                     "width_ok": info["width_mhz"] == mode["expect"]})
        tx = send_burst(args.iface, frames)
        item.update(tx)
        item["status"] = "ok" if item["width_ok"] and tx["errors"] == 0 else "mismatch"
        if tx["errors"]:
            item["error"] = f"{tx['errors']} 帧发送失败"
        results.append(item)
        payload["results"] = results
        payload["current"] = mode["label"]
        write_progress(args.progress, payload)
        print(json.dumps({"progress": True, "current": mode["label"], "item": item},
                         ensure_ascii=False), flush=True)

    # 恢复测试前的信道/带宽，避免把 monitor 留在 80 MHz
    restore_rc, restore_out, restore_err = set_channel(args.iface, original["channel"],
                                                       "HT20" if original["width_mhz"] <= 20 else "80MHZ")
    restore_ok = restore_rc == 0
    if not restore_ok:
        set_channel(args.iface, original["channel"], "HT20")
    payload.update({"status": "done", "finished_at": time.time(),
                    "elapsed": round(time.time() - started, 1),
                    "restored": {"channel": original["channel"],
                                 "width_mhz": original["width_mhz"],
                                 "ok": restore_ok, "error": restore_err[:200]},
                    "ok": all(r.get("status") == "ok" for r in results) and bool(results)})
    write_progress(args.progress, payload)
    print(json.dumps(payload, ensure_ascii=False))
    return 0 if payload["ok"] else 2

if __name__ == "__main__":
    sys.exit(main())

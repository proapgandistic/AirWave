#!/usr/bin/env python3
"""AirWave 主动 Probe 探测器。

由主程序以 sudo 调用；只用标准库，不依赖 scapy/mdk4。
在 monitor 接口上逐信道发送 Probe Request，并解析 Probe Response。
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


def run(cmd, timeout=10):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return r.returncode, (r.stdout or "").strip(), (r.stderr or "").strip()
    except Exception as e:
        return 1, "", str(e)


def iface_info(iface):
    rc, out, err = run(["iw", "dev", iface, "info"], timeout=6)
    if rc != 0:
        return None, err or "接口不存在"
    wiphy = re.search(r"wiphy\s+(\d+)", out)
    addr = re.search(r"addr\s+([0-9a-fA-F:]{17})", out)
    channel = re.search(r"channel\s+(\d+)", out)
    return {
        "phy": f"phy{wiphy.group(1)}" if wiphy else "",
        "addr": addr.group(1).lower() if addr else "",
        "channel": int(channel.group(1)) if channel else 0,
    }, ""


def channel_plan(iface):
    """返回允许主动发射的信道；DFS 纳入，no IR / disabled 仍跳过。

    DFS 信道在 regulatory 里带 radar detection，但 monitor 接口可以调到该信道
    发射；是否触发雷达检测/监管限制由现场环境和所在国家决定。
    """
    info, err = iface_info(iface)
    if not info:
        return [], [], [], [], err
    phy = info.get("phy")
    if not phy:
        return [], [], [], [], "无法确定 wiphy"
    rc, out, err = run(["iw", "phy", phy, "info"], timeout=10)
    if rc != 0:
        return [], [], [], [], err or "iw phy 读取失败"
    enabled, disabled, skipped, dfs = [], [], [], []
    for line in out.splitlines():
        m = re.search(r"\*\s+(\d+(?:\.\d+)?)\s+MHz\s+\[(\d+)\]", line)
        if not m:
            continue
        freq, ch = int(float(m.group(1))), int(m.group(2))
        if not (2412 <= freq <= 2484 or 5000 <= freq <= 5900):
            continue
        if "disabled" in line:
            disabled.append(ch)
            continue
        if "no IR" in line:
            skipped.append({"channel": ch, "reason": "no IR"})
            continue
        if "radar detection" in line:
            dfs.append(ch)
            enabled.append(ch)
            continue
        enabled.append(ch)
    return sorted(set(enabled)), sorted(set(disabled)), skipped, sorted(set(dfs)), ""


def parse_ies(data):
    ssid = b""
    i = 0
    while i + 2 <= len(data):
        eid, ln = data[i], data[i + 1]
        val = data[i + 2:i + 2 + ln]
        if eid == 0:
            ssid = val
            break
        i += 2 + ln
    return ssid


def radiotap_signal(pkt):
    """从 radiotap 里取 dBm antenna signal；没有就返回 None。"""
    if len(pkt) < 8:
        return None
    present = struct.unpack_from("<I", pkt, 4)[0]
    pos = 8
    fields = (
        (1 << 0, 8),   # TSFT
        (1 << 1, 1),   # Flags
        (1 << 2, 1),   # Rate
        (1 << 3, 4),   # Channel
        (1 << 4, 2),   # FHSS
    )
    for bit, size in fields:
        if present & bit:
            pos += size
    if present & (1 << 5):
        if pos < len(pkt):
            v = pkt[pos]
            # 0 dBm 在真实环境中极少见；驱动未填该字段时也常返回 0，按未知处理
            return None if v == 0 else (v - 256 if v > 127 else v)
    return None


def probe_frame(src, ssid: bytes):
    # radiotap: version 0, pad 0, len 8, present 0
    rt = bytes([0, 0, 8, 0, 0, 0, 0, 0])
    # type=0 subtype=4 (Probe Request)，小端 0x0040
    fc = struct.pack("<H", 0x0040)
    hdr = fc + b"\x00\x00" + b"\xff" * 6 + src + b"\xff" * 6 + b"\x00\x00"
    body = bytes([0, len(ssid)]) + ssid
    # 支持 1/2/5.5/11/6/9/12/18/24/36/48/54Mbps，兼容 2.4G/5G
    rates = bytes([1, 8, 0x82, 0x84, 0x8B, 0x96, 0x0C, 0x12, 0x18, 0x24])
    return rt + hdr + body + rates


def set_channel(iface, ch):
    rc, out, err = run(["iw", "dev", iface, "set", "channel", str(ch)], timeout=6)
    return rc == 0, err


def drain(sock):
    sock.setblocking(False)
    while True:
        try:
            sock.recv(4096)
        except BlockingIOError:
            break
        except OSError:
            break
    sock.setblocking(True)
    sock.settimeout(0.02)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--iface", required=True)
    ap.add_argument("--dwell", type=float, default=0.45)
    ap.add_argument("--rounds", type=int, default=4)
    ap.add_argument("--ssid", action="append", default=[])
    ap.add_argument("--channel", type=int, default=0)
    ap.add_argument("--bssid", default="")
    ap.add_argument("--progress-file", default="")
    args = ap.parse_args()

    result = {
        "ok": False, "iface": args.iface, "channels": [], "disabled": [],
        "skipped": [], "dfs": [], "targets": [], "sent": 0, "responses": [],
        "channel_errors": [], "send_errors": [], "tx_log": [],
        "requested_channel": args.channel, "target_bssid": args.bssid.lower(),
        "error": "", "seconds": 0.0,
    }
    started = time.time()
    iface = args.iface.strip()
    if not os.path.exists(f"/sys/class/net/{iface}"):
        result["error"] = f"monitor 接口 {iface} 不存在"
        print(json.dumps(result, ensure_ascii=False))
        return 1
    info, err = iface_info(iface)
    if not info or not info.get("addr"):
        result["error"] = err or "无法读取 monitor 接口 MAC"
        print(json.dumps(result, ensure_ascii=False))
        return 1

    channels, disabled, skipped, dfs, err = channel_plan(iface)
    result["disabled"] = disabled
    result["skipped"] = skipped
    result["dfs"] = dfs
    if err:
        result["error"] = err
        print(json.dumps(result, ensure_ascii=False))
        return 1
    if not channels:
        result["error"] = "没有允许主动发射的信道（全部 disabled / no IR）"
        print(json.dumps(result, ensure_ascii=False))
        return 1

    # 实验室定向模式：只发射指定信道；先按 regulatory 规则拒绝非法信道。
    if args.channel:
        if args.channel in disabled:
            result["error"] = f"CH{args.channel} 在当前 regulatory 下 disabled"
            print(json.dumps(result, ensure_ascii=False))
            return 1
        skip = next((x for x in skipped if int(x.get("channel", 0)) == args.channel), None)
        if skip:
            result["error"] = f"CH{args.channel} 不允许主动发射：{skip.get('reason')}"
            print(json.dumps(result, ensure_ascii=False))
            return 1
        if args.channel not in channels:
            result["error"] = f"CH{args.channel} 不在允许主动发射的信道列表中"
            print(json.dumps(result, ensure_ascii=False))
            return 1
        channels = [args.channel]

    targets = []
    for s in args.ssid:
        s = str(s).strip()
        if s and s not in targets:
            targets.append(s[:32])
    result["targets"] = ["<broadcast>"] + targets
    result["channels"] = channels

    src = bytes.fromhex(info["addr"].replace(":", ""))
    try:
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
        sock.bind((iface, 0))
        sock.settimeout(0.02)
    except Exception as e:
        result["error"] = f"raw socket 失败: {e}"
        print(json.dumps(result, ensure_ascii=False))
        return 1

    frame_specs = [("<broadcast>", probe_frame(src, b""))]
    frame_specs += [(s, probe_frame(src, s.encode("utf-8", "ignore"))) for s in targets]
    seen = {}
    tx_log = []

    def response_list():
        return sorted(seen.values(), key=lambda x: (-(x.get("rssi") or -999), x["bssid"]))

    def write_progress(status="running"):
        if not args.progress_file:
            return
        payload = {
            "status": status, "iface": args.iface, "channel": args.channel,
            "sent": result["sent"], "tx_log": tx_log, "responses": response_list(),
            "send_errors": result["send_errors"], "elapsed": round(time.time() - started, 1),
            "dfs": result["dfs"],
        }
        try:
            tmp = args.progress_file + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(payload, f, ensure_ascii=False)
            os.replace(tmp, args.progress_file)
        except Exception:
            pass

    try:
        for ch in channels:
            ok, ch_err = set_channel(iface, ch)
            if not ok:
                result["channel_errors"].append({"channel": ch, "error": ch_err or "set channel 失败"})
                continue
            time.sleep(0.02)
            drain(sock)
            ch_log = {"channel": ch, "frame": "Probe Request",
                      "targets": {label: 0 for label, _ in frame_specs},
                      "sent": 0, "errors": 0}
            tx_log.append(ch_log)
            last_progress = 0
            for _ in range(max(1, args.rounds)):
                for label, frame in frame_specs:
                    try:
                        n = sock.send(frame)
                        if n and n > 0:
                            result["sent"] += 1
                            ch_log["sent"] += 1
                            ch_log["targets"][label] = ch_log["targets"].get(label, 0) + 1
                        else:
                            raise OSError("send 返回 0")
                    except Exception as e:
                        ch_log["errors"] += 1
                        if len(result["send_errors"]) < 20:
                            result["send_errors"].append({"channel": ch, "target": label, "error": str(e)[:120]})
                        if len(result["channel_errors"]) < 30:
                            result["channel_errors"].append({"channel": ch, "error": f"send: {e}"})
                    time.sleep(0.012)
                if args.channel:
                    # 实验室定向模式：把 rounds 摊开到整个观测时长
                    time.sleep(max(0.05, min(1.0, args.dwell)))
                if time.time() - last_progress >= 0.25:
                    last_progress = time.time()
                    write_progress()
            deadline = time.time() + max(0.15, args.dwell)
            while time.time() < deadline:
                try:
                    pkt = sock.recv(4096)
                except socket.timeout:
                    continue
                except OSError:
                    break
                if len(pkt) < 24:
                    continue
                rtlen = struct.unpack_from("<H", pkt, 2)[0]
                if len(pkt) < rtlen + 24:
                    continue
                fc = struct.unpack_from("<H", pkt, rtlen)[0]
                subtype = (fc >> 4) & 0xF
                if subtype != 5:  # Probe Response
                    continue
                bssid = ":".join(f"{b:02x}" for b in pkt[rtlen + 16:rtlen + 22])
                if args.bssid and bssid.lower() != args.bssid.strip().lower():
                    continue
                # 802.11 管理帧头 24 字节；Probe Response 还有 12 字节固定字段
                # （timestamp 8 + beacon interval 2 + capability 2），IE 从 +36 开始。
                body = pkt[rtlen + 24:]
                ssid = parse_ies(body[12:])
                try:
                    text = ssid.decode("utf-8", "replace")
                except Exception:
                    text = ""
                rssi = radiotap_signal(pkt)
                old = seen.get(bssid)
                if old is None or (rssi is not None and (old.get("rssi") is None or rssi > old["rssi"])):
                    seen[bssid] = {
                        "bssid": bssid, "ssid": text, "channel": ch,
                        "rssi": rssi, "hidden": not bool(text),
                    }
            write_progress()
    except Exception as e:
        result["error"] = str(e)
    finally:
        try:
            sock.close()
        except Exception:
            pass

    result["tx_log"] = tx_log
    result["responses"] = response_list()
    result["seconds"] = round(time.time() - started, 2)
    result["ok"] = not bool(result["error"])
    write_progress("done" if result["ok"] else "error")
    print(json.dumps(result, ensure_ascii=False))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())

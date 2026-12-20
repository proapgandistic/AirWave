#!/usr/bin/env python3
"""PocketTerm35 / AirWave 同步与文件通道工具。

用法:
  python pi_sync.py status
  python pi_sync.py exec "uname -a"
  python pi_sync.py push            # wifi_tool 源码 -> Pi /home/kali/Desktop/AirWave
  python pi_sync.py pull            # Pi 的 config.json / scans / logs -> 本地 backups/pi
  python pi_sync.py upload a.txt b.txt   # 本地文件 -> Pi AirWave/assets
  python pi_sync.py download scans/xx.cap  # Pi 文件 -> 本地 downloads/
  python pi_sync.py install-key     # 把本机公钥装进 Pi，之后可免密 ssh
"""
import os
import sys
import socket
import posixpath

import paramiko

CANDIDATE_HOSTS = [h for h in os.environ.get("PI_HOSTS", "").split(",") if h] or [
    "127.0.0.1",
    "ftp.hexagonfilm.cn",
    "192.168.31.75",
]
USER = os.environ.get("PI_USER", "kali")
PASSWORD = os.environ.get("PI_PASS", "")  # 公开仓库不含默认口令；走密钥认证，必要时用 PI_PASS 环境变量
PORT = int(os.environ.get("PI_PORT", "7024"))
KEY_PATH = os.path.expanduser("~/.ssh/id_ed25519")

REMOTE_APP = "/home/kali/Desktop/AirWave"
LOCAL_REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
LOCAL_SRC = os.path.join(LOCAL_REPO, "wifi_tool")
LOCAL_BACKUP = os.path.join(LOCAL_REPO, "backups", "pi")
LOCAL_DOWNLOAD = os.path.join(LOCAL_REPO, "downloads")

PUSH_FILES = [
    "main.py",
    "active_probe.py",
    "lab_inject.py",
    "channel_assessment.py",
    "channel_occupancy.py",
    "phy_width_test.py",
    "public_ssids.json",
    "edge_sync_agent.py",
    "field_scan_loop.py",
    "airwave-field-scan.service",
    "requirements.txt",
    "run.sh",
    "airwave-launcher.sh",
    "airwave-kiosk.sh",
    "wifi-ap.sh",
    "wifi-connect.sh",
    "wifi-menu.sh",
    "AirWave.desktop",
    "WiFi连接管理.desktop",
    "开启WiFi热点模式.desktop",
]

# 仓库根目录文件，也要跟 Pi 运行目录保持一致
ROOT_FILES = [
    "VERSION",
]

GPS_FILES = [
    "__init__.py",
    "models.py",
    "parsers.py",
    "registry.py",
    "router.py",
    "samples.py",
    "service.py",
    "storage.py",
]

FONT_FILES = [
    "JetBrainsMono-Regular.woff2",
    "JetBrainsMono-Medium.woff2",
    "JetBrainsMono-Bold.woff2",
    "OFL.txt",
]


def tcp_ok(host, port=PORT, timeout=2.0):
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def pick_host(explicit=None):
    if explicit:
        return explicit
    for host in CANDIDATE_HOSTS:
        if tcp_ok(host):
            return host
    return None


def connect(host):
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    errors = []
    if os.path.exists(KEY_PATH):
        try:
            client.connect(host, port=PORT, username=USER, key_filename=KEY_PATH,
                           timeout=10, allow_agent=False, look_for_keys=False)
            return client
        except Exception as exc:  # noqa: BLE001
            errors.append(f"key: {exc}")
            client = paramiko.SSHClient()
            client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        client.connect(host, port=PORT, username=USER, password=PASSWORD,
                       timeout=10, allow_agent=False, look_for_keys=False)
        return client
    except Exception as exc:  # noqa: BLE001
        errors.append(f"password: {exc}")
    raise SystemExit("SSH 失败 " + host + " -> " + " | ".join(errors))


def run(client, cmd, timeout=180):
    _, out, err = client.exec_command(cmd, timeout=timeout)
    o = out.read().decode("utf-8", "replace")
    e = err.read().decode("utf-8", "replace")
    rc = out.channel.recv_exit_status()
    return rc, o, e


def cmd_status(host):
    print(f"host: {host}")
    client = connect(host)
    for label, c in [
        ("hostname", "hostname"),
        ("uptime", "uptime"),
        ("ip", "ip -4 -br addr show | grep -v '127.0.0.1'"),
        ("wifi", "nmcli -t -f NAME,DEVICE connection show --active"),
        ("airwave", "curl -s -o /dev/null -w '%{http_code}' --max-time 3 http://127.0.0.1:8000/ ; echo"),
        ("backend", "grep -c '\\-D 2 --force' " + REMOTE_APP + "/main.py"),
        ("disk", "df -h / | tail -1"),
        ("temp", "cat /sys/class/thermal/thermal_zone0/temp"),
    ]:
        rc, out, err = run(client, c)
        text = (out.strip() or err.strip()).replace("\n", " ")
        print(f"{label:9}: {text}")
    client.close()


def cmd_exec(host, command):
    client = connect(host)
    rc, out, err = run(client, command, timeout=600)
    sys.stdout.write(out)
    if err.strip():
        sys.stdout.write("[stderr] " + err)
    print(f"[exit] {rc}")
    client.close()


def ensure_dir(sftp, path):
    parts = path.strip("/").split("/")
    cur = ""
    for p in parts:
        cur += "/" + p
        try:
            sftp.stat(cur)
        except IOError:
            sftp.mkdir(cur)


def cmd_push(host):
    client = connect(host)
    sftp = client.open_sftp()
    sent = []
    for name in PUSH_FILES:
        src = os.path.join(LOCAL_SRC, name)
        if not os.path.exists(src):
            print(f"skip (missing): {name}")
            continue
        sftp.put(src, posixpath.join(REMOTE_APP, name))
        sent.append(name)
    for name in ROOT_FILES:
        src = os.path.join(LOCAL_REPO, name)
        if not os.path.exists(src):
            print(f"skip (missing root): {name}")
            continue
        sftp.put(src, posixpath.join(REMOTE_APP, name))
        sent.append(name)
    remote_gps = posixpath.join(REMOTE_APP, "gps")
    ensure_dir(sftp, remote_gps)
    for name in GPS_FILES:
        src = os.path.join(LOCAL_SRC, "gps", name)
        if not os.path.exists(src):
            print(f"skip (missing gps): {name}")
            continue
        sftp.put(src, posixpath.join(remote_gps, name))
        sent.append("gps/" + name)
    remote_fonts = posixpath.join(REMOTE_APP, "fonts")
    ensure_dir(sftp, remote_fonts)
    for name in FONT_FILES:
        src = os.path.join(LOCAL_SRC, "fonts", name)
        if not os.path.exists(src):
            print(f"skip (missing font): {name}")
            continue
        sftp.put(src, posixpath.join(remote_fonts, name))
        sent.append("fonts/" + name)
    sftp.close()
    run(client, f"chmod +x {REMOTE_APP}/*.sh; chown -R kali:kali {REMOTE_APP}")
    rc, out, _ = run(client, f"grep -c '\\-D 2 --force' {REMOTE_APP}/main.py")
    print(f"pushed {len(sent)} files -> {REMOTE_APP}")
    print(f"cuda-flag lines on Pi: {out.strip()}")
    client.close()


def cmd_pull(host):
    os.makedirs(LOCAL_BACKUP, exist_ok=True)
    client = connect(host)
    sftp = client.open_sftp()
    items = []
    for remote_dir in ("", "scans", "logs", "assets"):
        remote_path = posixpath.join(REMOTE_APP, remote_dir) if remote_dir else REMOTE_APP
        try:
            listing = sftp.listdir(remote_path)
        except IOError:
            continue
        for name in listing:
            if remote_dir == "" and name not in ("config.json", "known.json"):
                continue
            if name.startswith(".git"):
                continue
            rp = posixpath.join(remote_path, name)
            try:
                if sftp.stat(rp).st_size is None:
                    continue
            except IOError:
                continue
            target_dir = os.path.join(LOCAL_BACKUP, remote_dir) if remote_dir else LOCAL_BACKUP
            os.makedirs(target_dir, exist_ok=True)
            lp = os.path.join(target_dir, name)
            try:
                sftp.get(rp, lp)
                items.append(os.path.relpath(lp, LOCAL_BACKUP))
            except IOError as exc:
                print(f"skip {remote_dir}/{name}: {exc}")
    sftp.close()
    client.close()
    print(f"pulled {len(items)} files -> {LOCAL_BACKUP}")
    for i in items[:20]:
        print("  " + i)


def cmd_upload(host, files):
    client = connect(host)
    sftp = client.open_sftp()
    target = posixpath.join(REMOTE_APP, "assets")
    ensure_dir(sftp, target)
    for f in files:
        if not os.path.exists(f):
            print(f"missing: {f}")
            continue
        dest = posixpath.join(target, os.path.basename(f))
        sftp.put(f, dest)
        print(f"uploaded {f} -> {dest}")
    sftp.close()
    run(client, f"chown -R kali:kali {target}")
    client.close()


def cmd_download(host, remote):
    os.makedirs(LOCAL_DOWNLOAD, exist_ok=True)
    client = connect(host)
    sftp = client.open_sftp()
    rp = remote if remote.startswith("/") else posixpath.join(REMOTE_APP, remote)
    lp = os.path.join(LOCAL_DOWNLOAD, os.path.basename(remote))
    sftp.get(rp, lp)
    sftp.close()
    client.close()
    print(f"downloaded {rp} -> {lp}")


def cmd_install_key(host):
    pub = KEY_PATH + ".pub"
    if not os.path.exists(pub):
        raise SystemExit("本机没有公钥: " + pub)
    client = connect(host)
    run(client, "mkdir -p ~/.ssh && chmod 700 ~/.ssh && touch ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys")
    key = open(pub, encoding="utf-8").read().strip()
    run(client, f"grep -qF '{key}' ~/.ssh/authorized_keys || echo '{key}' >> ~/.ssh/authorized_keys")
    rc, out, err = run(client, "wc -l < ~/.ssh/authorized_keys")
    print(f"authorized_keys lines: {out.strip()}")
    client.close()


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return 1
    action = sys.argv[1]
    args = sys.argv[2:]
    host = pick_host(os.environ.get("PI_HOST"))
    if action == "status":
        if not host:
            print("Pi 不可达，已尝试: " + ", ".join(CANDIDATE_HOSTS))
            return 2
        cmd_status(host)
        return 0
    if not host:
        print("Pi 不可达，已尝试: " + ", ".join(CANDIDATE_HOSTS))
        return 2
    print(f"-> {host}")
    if action == "exec":
        cmd_exec(host, " ".join(args))
    elif action == "push":
        cmd_push(host)
    elif action == "pull":
        cmd_pull(host)
    elif action == "upload":
        cmd_upload(host, args)
    elif action == "download":
        cmd_download(host, args[0])
    elif action == "install-key":
        cmd_install_key(host)
    else:
        print(__doc__)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

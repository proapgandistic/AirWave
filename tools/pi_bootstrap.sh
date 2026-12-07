#!/usr/bin/env bash
# Pi 侧一次性收尾脚本：修正代码/权限、重启 AirWave、验证 GPU 节点
# 由 Windows 通过 pi_sync.py exec 远程执行
set -u
APP=/home/kali/Desktop/AirWave
say() { echo "[bootstrap] $*"; }

say "1) 代码一致性"
grep -n "\-D 2 --force" "$APP/main.py" | head -3 || echo "WARN: main.py 仍未使用 -D 2"

say "2) 权限修正（config.json 之前是 root 拥有，kali 跑服务写不进去）"
chown -R kali:kali "$APP"
chmod +x "$APP"/*.sh 2>/dev/null

say "3) 清理旧进程"
pkill -f "python3 main.py" 2>/dev/null
sleep 1

say "4) 以 kali 身份后台启动（不弹窗、不占终端）"
sudo -u kali bash -c "cd $APP && setsid -f python3 main.py >logs/airwave.log 2>&1 </dev/null"
sleep 6
ps -eo user,pid,args | grep "[m]ain.py" | head -2

say "5) 本机 HTTP"
curl -s -o /dev/null -w "http=%{http_code}\n" --max-time 5 http://127.0.0.1:8000/

say "6) 无线优先级（在家时自动回到小池塘2.0）"
sudo nmcli connection modify "小池塘2.0" connection.autoconnect yes connection.autoconnect-priority 100 2>&1 | head -2
sudo nmcli connection modify "IOV_LA144265" connection.autoconnect-priority 10 2>&1 | head -2
nmcli -t -f NAME,AUTOCONNECT,AUTOCONNECT-PRIORITY connection show | grep -E "小池塘|IOV" || true

say "7) 到 Windows GPU 节点连通性"
if ping -c 1 -W 2 192.168.31.139 >/dev/null 2>&1; then
  echo "windows: reachable"
  sudo -u kali ssh -o BatchMode=yes -o StrictHostKeyChecking=no -o ConnectTimeout=6 7950x@192.168.31.139 "echo ssh_ok" 2>&1 | tail -1
else
  echo "windows: UNREACHABLE（Pi 当前不在 192.168.31.0/24，无法直连 GPU 节点）"
fi

say "done"

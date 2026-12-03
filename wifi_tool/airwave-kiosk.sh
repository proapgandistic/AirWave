#!/bin/bash
# ============================================
#  AirWave 掌机 Kiosk 启动（PocketTerm35 / 640×480）
#  用法： ./airwave-kiosk.sh [URL]
#  默认 URL: http://127.0.0.1:8000/
#
#  说明：不做开机自启。需要时把这个脚本挂到桌面图标或
#  手动执行；要自启请自行在 ~/.config/autostart 里加 .desktop。
# ============================================
set -u

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
URL="${1:-http://127.0.0.1:8000/}"

# 1) 等后端起来（最多 30 秒）
for _ in $(seq 1 60); do
    if curl -sf -o /dev/null --max-time 1 "$URL"; then
        break
    fi
    sleep 0.5
done

# 2) 找浏览器
BROWSER=""
for c in chromium chromium-browser google-chrome google-chrome-stable; do
    if command -v "$c" >/dev/null 2>&1; then
        BROWSER="$(command -v "$c")"
        break
    fi
done
if [ -z "$BROWSER" ]; then
    echo "[!] 未找到 Chromium，请先安装：sudo apt install -y chromium" >&2
    exit 1
fi

# 3) 关掉息屏（仅 X11；Wayland 下用 wlr-randr 自行控制）
if [ "${XDG_SESSION_TYPE:-}" != "wayland" ] && command -v xset >/dev/null 2>&1; then
    xset s off -dpms 2>/dev/null || true
    xset s noblank 2>/dev/null || true
fi

# 4) kiosk 全屏。force-device-scale-factor=1 很关键：
#    3.5 寸 640×480 在 X 下 DPI 很高，不加会被 Chromium 放大成 320×240 逻辑像素。
exec "$BROWSER" \
    --kiosk \
    --start-fullscreen \
    --window-size=640,480 \
    --window-position=0,0 \
    --force-device-scale-factor=1 \
    --high-dpi-support=1 \
    --disable-pinch \
    --overscroll-history-navigation=0 \
    --no-first-run \
    --no-default-browser-check \
    --disable-features=Translate,MediaRouter \
    --user-data-dir="$HOME/.config/airwave-kiosk" \
    "$URL"

#!/data/data/com.termux/files/usr/bin/bash
# AirWave 手机侧定位上报：循环取坐标 POST 到 Pi 后端 /api/location
# 依赖：pkg install termux-api jq curl；Termux:API 配套 App 已安装并授予位置权限
URL="${AIRWAVE_LOC_URL:-http://192.168.31.75:8000/api/location}"
INTERVAL="${AIRWAVE_LOC_INTERVAL:-10}"

termux-wake-lock
trap 'termux-wake-unlock' EXIT

post_location() {
  local loc="$1"
  [ -z "$loc" ] && return 1
  local lat lon alt acc
  lat=$(echo "$loc" | jq -r '.latitude // empty')
  lon=$(echo "$loc" | jq -r '.longitude // empty')
  alt=$(echo "$loc" | jq -r '.altitude // empty')
  acc=$(echo "$loc" | jq -r '.accuracy // empty')
  [ -z "$lat" ] || [ -z "$lon" ] && return 1
  local alt_j="${alt:-null}" acc_j="${acc:-null}"
  curl -s -X POST "$URL" -H 'Content-Type: application/json' \
    -d "{\"lat\":$lat,\"lon\":$lon,\"alt\":$alt_j,\"accuracy\":$acc_j,\"source\":\"android_termux\"}" \
    -o /dev/null -w 'POST %{http_code}\n'
}

while true; do
  loc=$(termux-location -p gps -r once 2>/dev/null)
  [ -z "$loc" ] && loc=$(termux-location -p network -r once 2>/dev/null)
  post_location "$loc"
  sleep "$INTERVAL"
done

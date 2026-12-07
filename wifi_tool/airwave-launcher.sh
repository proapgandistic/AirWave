#!/bin/bash
# ============================================
#  AirWave 启动向导
#  选择 monitor 网卡 → airmon-ng → 启动后端 → 开浏览器
#  退出时自动恢复 Kali 原生状态
# ============================================

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
LOG_DIR="$SCRIPT_DIR/logs"
LAUNCHER_LOG="$LOG_DIR/launcher.log"
AIRWAVE_LOG="$LOG_DIR/airwave.log"
CONFIG_FILE="$SCRIPT_DIR/config.json"
MAIN_PY="$SCRIPT_DIR/main.py"

mkdir -p "$LOG_DIR"

# 颜色
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m'

info()  { echo -e "${CYAN}[*]${NC} $1" | tee -a "$LAUNCHER_LOG"; }
ok()    { echo -e "${GREEN}[+]${NC} $1" | tee -a "$LAUNCHER_LOG"; }
warn()  { echo -e "${YELLOW}[!]${NC} $1" | tee -a "$LAUNCHER_LOG"; }
err()   { echo -e "${RED}[-]${NC} $1" | tee -a "$LAUNCHER_LOG"; }
# 失败时先在屏幕上停一下，避免终端窗口一闪而过看不到原因
die()   { err "$1"; echo ""; if [ -t 0 ]; then read -p "  按回车关闭窗口..." _; fi; exit 1; }

# 记录启动前的服务状态，用于恢复
NM_WAS_ACTIVE=false
WPA_WAS_ACTIVE=false
MONITOR_IFACE=""
MONITOR_PHY=""

# ========== 停止后端（绝对路径/相对路径两种启动方式都要覆盖） ==========
stop_backend() {
    if [ -n "$MAIN_PID" ]; then
        kill "$MAIN_PID" 2>/dev/null
        sleep 1
        kill -9 "$MAIN_PID" 2>/dev/null
    fi
    pkill -f "AirWave/main.py" 2>/dev/null
    pkill -f "python3 main.py" 2>/dev/null
    sleep 1
    # 端口兜底：残留实例会占住 8000，导致新实例启动即崩
    if command -v fuser >/dev/null 2>&1; then
        sudo fuser -k -n tcp 8000 >/dev/null 2>&1
        sleep 1
    fi
}

# ========== 清理恢复函数 ==========
cleanup() {
    echo ""
    info "正在停止 AirWave 并恢复 Kali 原生状态..."

    stop_backend
    info "  后端服务已停止"

    # 2. 停止 monitor 接口（airmon-ng stop）
    if [ -n "$MONITOR_IFACE" ]; then
        sudo airmon-ng stop "$MONITOR_IFACE" >/dev/null 2>&1
        info "  Monitor 接口 $MONITOR_IFACE 已停止，网卡恢复 managed"
        # 把这块网卡重新交还给 NetworkManager
        if [ "$NM_WAS_ACTIVE" = true ]; then
            sudo nmcli device set "${MONITOR_IFACE%mon}" managed yes 2>/dev/null
            info "  ${MONITOR_IFACE%mon} 已交回 NetworkManager 管理"
        fi
    fi

    # 3. 仅当 NetworkManager 确实被停过才恢复（正常流程下它一直在跑）
    if systemctl is-active --quiet NetworkManager 2>/dev/null; then
        :
    elif [ "$NM_WAS_ACTIVE" = true ]; then
        sudo systemctl start NetworkManager 2>/dev/null
        info "  NetworkManager 已恢复"
    fi
    if [ "$WPA_WAS_ACTIVE" = true ] && ! systemctl is-active --quiet wpa_supplicant 2>/dev/null; then
        sudo systemctl start wpa_supplicant 2>/dev/null
        info "  wpa_supplicant 已恢复"
    fi

    ok "Kali 已恢复原生状态"
    echo ""
    exit 0
}

trap cleanup EXIT INT TERM

# ========== 主流程 ==========
clear
echo ""
echo -e "${BOLD}${CYAN}╔══════════════════════════════════════╗${NC}"
echo -e "${BOLD}${CYAN}║          AirWave 启动向导              ║${NC}"
echo -e "${BOLD}${CYAN}╚══════════════════════════════════════╝${NC}"
echo ""

# ---- 步骤1：选择 monitor 网卡 ----
info "扫描无线网卡..."
echo ""

# 用 iw dev 列出所有无线接口
mapfile -t PHY_LIST < <(iw dev 2>/dev/null | grep -oP 'phy#[0-9]+' | sort -u)

if [ ${#PHY_LIST[@]} -eq 0 ]; then
    err "未检测到任何无线网卡"
    exit 1
fi

# 列出每个 phy 的接口信息
echo -e "${GREEN}╔══════════════════════════════════════╗${NC}"
echo -e "${GREEN}║       请选择 Monitor 网卡              ║${NC}"
echo -e "${GREEN}╚══════════════════════════════════════╝${NC}"
echo ""

# ---- 识别网卡型号 / 驱动 / monitor 能力 ----
phy_driver() {
    basename "$(readlink -f "/sys/class/ieee80211/phy$1/device/driver" 2>/dev/null)" 2>/dev/null || echo "unknown"
}

phy_model() {
    local n="$1" drv p vid pid prod
    drv=$(phy_driver "$n")
    p="/sys/class/ieee80211/phy$n/device"
    if [ -f "$p/../idVendor" ]; then
        vid=$(cat "$p/../idVendor" 2>/dev/null)
        pid=$(cat "$p/../idProduct" 2>/dev/null)
        prod=$(cat "$p/../product" 2>/dev/null)
        case "$vid:$pid" in
            0e8d:7612) echo "MediaTek MT7612U (USB 双频)";;
            0e8d:7610) echo "MediaTek MT7610U (USB)";;
            148f:761a) echo "MediaTek/Ralink MT7610U (USB)";;
            *)         echo "${prod:-USB WiFi} ($vid:$pid)";;
        esac
    else
        case "$drv" in
            brcmfmac) echo "Broadcom BCM43430/43455 (板载 SDIO)";;
            rtw_*)    echo "Realtek ${drv#rtw_} (板载)";;
            *)        echo "板载 WiFi ($drv)";;
        esac
    fi
}

phy_monitor_support() {
    local drv
    drv=$(phy_driver "$1")
    # 板载 Broadcom 即使 phy 信息里列了 monitor，实际抓包基本不可用
    case "$drv" in
        brcmfmac|brcmsmac) echo "不可靠"; return;;
    esac
    if iw phy "phy$1" info 2>/dev/null \
        | sed -n '/Supported interface modes/,/^[^[:space:]]/p' \
        | grep -q '\* monitor'; then
        echo "支持"
    else
        echo "不支持"
    fi
}

echo -e "  ${CYAN}提示：板载网卡一般不支持 monitor；USB 外置双频卡（MT7612U）才是抓包用的那块${NC}"
echo ""

idx=1
declare -a IFACE_NAMES      # 显示的物理/基础接口名
declare -a IFACE_PHYS
declare -a IFACE_MON        # 该 phy 是否支持 monitor
declare -a IFACE_MONNAMES   # 该 phy 对应的 monitor 接口名（已存在则复用）
for phy in "${PHY_LIST[@]}"; do
    phy_num="${phy#phy#}"

    # 取出该 phy 下所有真正的 netdev 接口（跳过 Unnamed/non-netdev 的 P2P-device）
    block=$(iw dev 2>/dev/null | awk -v p="$phy" '
        $0 == p {found=1; next}
        found && /^phy#/ {exit}
        found {print}
    ')
    base_if=$(echo "$block" | awk '/^[[:space:]]*Interface/ {print $2}' | grep -v 'mon$' | head -1)
    mon_if=$(echo "$block" | awk '/^[[:space:]]*Interface/ {print $2}' | grep 'mon$' | head -1)
    show_if="${base_if:-${mon_if%mon}}"
    [ -z "$show_if" ] && continue

    # 该 phy 已有的 monitor 接口名；没有则用 基础名+mon
    if [ -n "$mon_if" ]; then
        mon_name="$mon_if"
    else
        mon_name="${show_if}mon"
    fi

    iface_addr=$(iw dev "$show_if" info 2>/dev/null | awk '/^[[:space:]]*addr/ {print $2; exit}')
    iface_type=$(iw dev "$show_if" info 2>/dev/null | awk '/^[[:space:]]*type/ {print $2; exit}')
    iface_ssid=$(iw dev "$show_if" info 2>/dev/null | awk '/^[[:space:]]*ssid/ {$1=""; sub(/^ /,""); print; exit}')
    iface_ip=$(ip -4 -o addr show dev "$show_if" 2>/dev/null | awk '{print $4}')
    iface_model=$(phy_model "$phy_num")
    iface_drv=$(phy_driver "$phy_num")
    iface_mon=$(phy_monitor_support "$phy_num")

    if [ -n "$mon_if" ]; then
        state="monitor 已在运行（$mon_if）"
    elif [ -n "$iface_ssid" ]; then
        ssid_dec=$(printf '%b' "$iface_ssid")
        state="已连 $ssid_dec"
        [ -n "$iface_ip" ] && state="$state（$iface_ip，当前上网/SSH 链路）"
    elif [ -n "$iface_ip" ]; then
        state="有 IP $iface_ip"
    else
        state="未连接"
    fi

    IFACE_NAMES+=("$show_if")
    IFACE_PHYS+=("$phy_num")
    IFACE_MON+=("$iface_mon")
    IFACE_MONNAMES+=("$mon_name")

    printf "  ${GREEN}%d${NC}. %-6s %-34s MAC: %-17s 模式: %-9s monitor: %-4s\n" \
        "$idx" "$show_if" "$iface_model" "$iface_addr" "$iface_type" "$iface_mon"
    printf "     驱动: %-10s phy#%-3s 状态: %s\n" "$iface_drv" "$phy_num" "$state"
    idx=$((idx+1))
done

echo ""
echo -e "${GREEN}╚══════════════════════════════════════╝${NC}"
echo ""
read -p "  请选择网卡 [1-$((idx-1))]: " choice

if ! [[ "$choice" =~ ^[0-9]+$ ]] || [ "$choice" -lt 1 ] || [ "$choice" -gt "$((idx-1))" ]; then
    die "无效选择"
fi

SELECTED_IFACE="${IFACE_NAMES[$((choice-1))]}"
SELECTED_PHY="${IFACE_PHYS[$((choice-1))]}"

if [ "${IFACE_MON[$((choice-1))]}" != "支持" ] && [ "${IFACE_MON[$((choice-1))]}" != "已是monitor" ]; then
    die "所选网卡 $SELECTED_IFACE (phy#$SELECTED_PHY) 不支持 monitor 模式，请改选 USB 外置的 MT7612U"
fi

# 复用已有 monitor 名，绝不重复后缀（避免 wlan1monmon）
MONITOR_IFACE="${IFACE_MONNAMES[$((choice-1))]}"
ok "已选择: $SELECTED_IFACE (phy#$SELECTED_PHY)，Monitor 接口: $MONITOR_IFACE"
if ip -4 -o addr show dev "$SELECTED_IFACE" 2>/dev/null | grep -q .; then
    warn "  注意：$SELECTED_IFACE 当前承载网络，切 monitor 后这条链路会断（本地屏操作无碍，SSH 会掉线）"
fi
echo ""

# ---- 步骤2：温和准备（保留另一块网卡的上网链路）----
info "检查网络服务状态..."
if systemctl is-active --quiet NetworkManager 2>/dev/null; then
    NM_WAS_ACTIVE=true
    info "  NetworkManager: 运行中（保持运行，不执行 check kill）"
else
    info "  NetworkManager: 未运行"
fi
if systemctl is-active --quiet wpa_supplicant 2>/dev/null; then
    WPA_WAS_ACTIVE=true
    info "  wpa_supplicant: 运行中（保持运行）"
else
    info "  wpa_supplicant: 未运行"
fi

echo ""
info "只清理残留的抓包进程（不动 NetworkManager / wpa_supplicant）..."
sudo pkill -f airodump-ng 2>/dev/null
sudo pkill -f aireplay-ng 2>/dev/null
sudo pkill -f hcxdumptool 2>/dev/null
sudo pkill -f "reaver" 2>/dev/null
sudo pkill -f "wash -" 2>/dev/null
sleep 1
ok "清理完成（上网网卡不受影响）"

# 让 NM 不再接管这块要切 monitor 的网卡，避免它把接口拉回 managed
if [ "$NM_WAS_ACTIVE" = true ]; then
    sudo nmcli device set "$SELECTED_IFACE" managed no 2>/dev/null
    info "  已将 $SELECTED_IFACE 移出 NetworkManager 接管（仅在本次运行期间）"
fi
echo ""

# ---- 步骤3：创建或复用 monitor 接口 ----
if [ -d "/sys/class/net/$MONITOR_IFACE" ]; then
    iface_type=$(iw dev "$MONITOR_IFACE" info 2>/dev/null | awk '/^[[:space:]]*type/ {print $2; exit}')
    if [ "$iface_type" = "monitor" ]; then
        ok "复用已有 monitor 接口 $MONITOR_IFACE（type: monitor）"
    else
        die "接口 $MONITOR_IFACE 已存在但类型是 $iface_type，请先执行 sudo airmon-ng stop $MONITOR_IFACE 再重试"
    fi
else
    info "执行 airmon-ng start $SELECTED_IFACE ..."
    sudo airmon-ng start "$SELECTED_IFACE" >/dev/null 2>&1
    sleep 2
    iface_type=$(iw dev "$MONITOR_IFACE" info 2>/dev/null | awk '/^[[:space:]]*type/ {print $2; exit}')
    if [ "$iface_type" = "monitor" ]; then
        ok "Monitor 接口 $MONITOR_IFACE 创建成功（type: monitor）"
    else
        die "Monitor 接口 $MONITOR_IFACE 创建失败：确认网卡支持 monitor，或先 sudo airmon-ng stop 清理残留接口"
    fi
fi

# 启动 monitor 接口
sudo ip link set "$MONITOR_IFACE" up 2>/dev/null

# 检查另一块网卡的上网链路是否还在
if [ "$NM_WAS_ACTIVE" = true ]; then
    LAN_IFACE=$(nmcli -t -f DEVICE,TYPE,STATE device status 2>/dev/null \
        | awk -F: '$2=="wifi" && $3=="connected" {print $1; exit}')
    if [ -n "$LAN_IFACE" ]; then
        LAN_IP=$(ip -4 -o addr show dev "$LAN_IFACE" 2>/dev/null | awk '{print $4}')
        ok "上网链路保留：$LAN_IFACE 仍已连接（$LAN_IP）"
    else
        warn "未检测到已连接的 WiFi 上网链路，可用右上角网络菜单手动连接 wlan0"
    fi
fi
echo ""

# ---- 步骤4：写入 config.json ----
info "写入配置（monitor_interface: $MONITOR_IFACE）..."
python3 -c "
import json, sys
config_file = '$CONFIG_FILE'
try:
    with open(config_file) as f:
        config = json.load(f)
except:
    config = {}
config['monitor_interface'] = '$MONITOR_IFACE'
with open(config_file, 'w') as f:
    json.dump(config, f, indent=2, ensure_ascii=False)
print('  配置已写入')
" 2>&1 | tee -a "$LAUNCHER_LOG"
echo ""

# ---- 步骤5：启动后端服务 ----
info "启动 AirWave 后端服务..."
info "  日志: $AIRWAVE_LOG"

# 杀掉可能残留的旧进程（含以相对路径启动的实例），并确保 8000 端口释放
stop_backend
info "  已清理旧实例"

# 启动（后台）
cd "$SCRIPT_DIR"
nohup python3 "$MAIN_PY" > "$AIRWAVE_LOG" 2>&1 &
MAIN_PID=$!
info "  进程 PID: $MAIN_PID"

# 等待服务就绪（必须同时满足：本 PID 活着 + HTTP 200）
info "等待服务启动（最多 15 秒）..."
ready=false
for i in $(seq 1 15); do
    if ! kill -0 "$MAIN_PID" 2>/dev/null; then
        break
    fi
    if curl -s -o /dev/null -w "%{http_code}" http://127.0.0.1:8000/ 2>/dev/null | grep -q "200"; then
        ready=true
        break
    fi
    sleep 1
    echo -n "."
done
echo ""

if [ "$ready" = false ]; then
    die "服务启动失败（PID $MAIN_PID 已退出或端口 8000 被占用），请查看日志: $AIRWAVE_LOG"
fi

ok "AirWave 服务已启动！"
echo ""

# ---- 步骤6：打开浏览器 ----
info "打开浏览器 http://127.0.0.1:8000 ..."
if command -v xdg-open &>/dev/null; then
    xdg-open http://127.0.0.1:8000 >/dev/null 2>&1 &
elif command -v firefox &>/dev/null; then
    firefox http://127.0.0.1:8000 >/dev/null 2>&1 &
elif command -v chromium &>/dev/null; then
    chromium http://127.0.0.1:8000 >/dev/null 2>&1 &
else
    warn "未找到浏览器，请手动打开 http://127.0.0.1:8000"
fi
echo ""

# ---- 运行中状态 ----
echo -e "${BOLD}${GREEN}╔══════════════════════════════════════╗${NC}"
echo -e "${BOLD}${GREEN}║       AirWave 运行中                  ║${NC}"
echo -e "${BOLD}${GREEN}╚══════════════════════════════════════╝${NC}"
echo ""
echo -e "  Monitor 接口: ${GREEN}$MONITOR_IFACE${NC}"
echo -e "  Web UI:       ${GREEN}http://127.0.0.1:8000${NC}"
echo -e "  局域网访问:    http://<Kali-IP>:8000"
echo -e "  后端日志:     $AIRWAVE_LOG"
echo -e "  启动器日志:   $LAUNCHER_LOG"
echo ""
echo -e "${CYAN}──────────────────────────────────────────${NC}"
echo ""
echo -e "  按 ${YELLOW}Q${NC} 停止服务并恢复 Kali 原生状态"
echo -e "  或直接${YELLOW}关闭此窗口${NC}也会停止并恢复"
echo ""
echo -e "${CYAN}──────────────────────────────────────────${NC}"
echo ""

# 等待用户按 Q
while true; do
    read -t 1 -n 1 key
    if [ "$key" = "q" ] || [ "$key" = "Q" ]; then
        break
    fi
    # 检查服务是否还在运行
    if ! kill -0 "$MAIN_PID" 2>/dev/null; then
        err "后端服务意外退出，查看日志: $AIRWAVE_LOG"
        tail -10 "$AIRWAVE_LOG"
        break
    fi
done

# cleanup 会被 trap 自动调用

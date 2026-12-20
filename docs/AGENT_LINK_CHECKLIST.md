# AirWave 外场链路 Agent 检查清单

> 适用：外场采集、GPS 轨迹、AP/STA 扫描、FRP 远程管理排障。Agent 接手 AirWave 任务前先读本清单；不要只凭“frpc online”“edge agent online”“8000 在监听”下结论。
>
> 总手册对应位置：`C:\Users\7950x\Desktop\devstuff\for_agent\README.md` §9.13。

## 1. 角色与边界

| 角色 | 设备 / 进程 | 职责 | 不要混淆 |
|---|---|---|---|
| 手机 / 浏览器 | OwnTracks、Safari、Chrome 等 | 产生定位样本；浏览器页面通过 `watchPosition` 上报通用轨迹 | GPS 来源不是 Pi 上的 WiFi 扫描 |
| Pi Kali 边缘节点 | `field_scan_loop.py`、`airodump-ng`、`edge_sync_agent.py`、`airwave-web.service` | 空口 AP/STA 扫描、本地 Web 页、本地扫描/轨迹缓存、边缘增量同步 | Pi 不是权威中心库；断网时本地缓存，恢复后补传 |
| FTW Windows 中心 | `center/server.py`、`tls_edge_proxy.py`、`mqtt_bridge.py`、Mosquitto | 中心 SQLite 汇聚、观测页、TLS 公网入口、MQTT/WSS 桥接 | 中心管理主页不通过 `28080` 对公网开放 |

## 2. 位置信号链路

### 2.1 当前主链路：OwnTracks MQTT over WSS

```text
iPhone OwnTracks
  -- wss://ftp.hexagonfilm.cn:28080/mqtt -->
FTW TLS 边缘 :28080（`/mqtt` WebSocket Upgrade）
  --> Mosquitto WSS 127.0.0.1:8083
  --> Mosquitto MQTT 127.0.0.1:1883
  --> `center/mqtt_bridge.py`
  --> 中心 127.0.0.1:8010 `/api/location`
  --> `airwave_center.db` 与 `gps_runtime/location_samples.db`
```

### 2.2 通用浏览器轨迹

```text
浏览器 `/track?token=<track_token>`
  -- HTTPS :28080 -->
FTW TLS 边缘 --> 中心 8010 `/api/location`
```

### 2.3 旧 Pi 兜底链路

旧配置可能把手机发到 Pi `:8000/api/location` 或旧 `:18443` 网关；FTW 链路健康时，Pi 只做无状态转发到中心。新配置应直接使用 FTW `28080` 地址，Pi 转发只用于兼容旧 App 配置。

**口径**：Pi 没有专用 GPS 模块；边缘 agent 只是读取中心缓存 `/api/location`，用于扫描批次与目标事件的坐标匹配。

## 3. WiFi 扫描链路

```text
Pi `airodump-ng wlan1mon`（bg / a / tool 临时包）
  --> `scan_*.json` 与 `/tmp/wifiscan_*.cap`
  --> `edge_sync_agent.py`
  --> FTW 中心 8010：
      `/api/edge/status`
      `/api/edge/gps/batch`
      `/api/edge/scans`
  --> 中心库 `scan_batches`、`scan_target_events`
```

坐标匹配口径：

- 每个 AP、关联 STA、未关联 STA、探测事件保留独立时间戳。
- 按事件时间（`event_ts` / `first_seen_ts` / `last_seen_ts`）匹配最近 GPS 样本并做时间插值，不是只按批次中点模糊匹配。
- 地图坐标是“采集者/Pi/手机听到目标时的观察者位置”，不是 AP/STA 的物理安装位置；随机 MAC、Probe Request、未关联 STA 不能直接等同人数。

## 4. FRP 远程管理链路

```text
Pi `frpc` 主动出向 --> FTW frps :7000（控制面，token 鉴权）
  --> 代理 `pi-ssh`，remotePort 7024
  --> Pi 本机 127.0.0.1:22
```

- `7024` 只映射 SSH，不暴露 Pi `8000`、中心 `8010`、MQTT `1883`。
- FTW 本机回环入口：

```powershell
ssh -i C:\Users\7950x\.ssh\id_ed25519 -p 7024 kali@127.0.0.1
```

- 外网视角入口：`ssh -p 7024 kali@ftp.hexagonfilm.cn`；从 FTW 或家里打公网域名 `7024` 可能因 hairpin 超时，这不是隧道故障。

## 5. 端口清单

### 5.1 FTW

| 端口 | 绑定 | 角色 | 检查点 |
|---|---|---|---|
| `8010` | `0.0.0.0` | 中心 FastAPI 服务；edge token 接口、观测 API | `GET /api/health`；节点状态、扫描批次、GPS 样本 |
| `28080` | `0.0.0.0` | 公网 TLS 边缘；白名单 `POST /api/location`、`GET /track`、WSS `/mqtt` | 解密后转发到 `8010` 或 `8083`；不暴露中心管理主页 |
| `1883` | `127.0.0.1` | Mosquitto 本机 MQTT，仅供桥接和诊断 | 不对公网开放 |
| `8083` | `127.0.0.1` | Mosquitto MQTT-over-WebSocket | 仅供 TLS 边缘 WSS 回环转发 |
| `8883` | `0.0.0.0` | 可选原生 MQTTS 监听；当前公网未映射 | 不要把它当成现有 WSS 主链路 |
| `7000` | `::` | frps 控制面；红线只读观察 | 禁止封禁、改动、重启 frps |
| `7024` | `::` | frps 动态 TCP 代理，Pi SSH | 仅 `pi-ssh` online 时绑定 |
| `7500` | `127.0.0.1` | frps 面板 API | 只读查看代理状态 |
| `7501` | `127.0.0.1` | 本地控制台 | 不对公网开放 |

### 5.2 Pi

| 端口 | 角色 | 检查点 |
|---|---|---|
| `8000` | Pi 本地 AirWave Web UI，绑热点 LAN（例如 `172.20.10.4:8000`） | 不经 FRP 暴露；只能在热点同网段或 SSH 隧道访问 |
| `18443` | 旧 field ingest TLS 代理 / 回滚路径 | 当前公网 `28080` 已切到 FTW，不是 Pi 监听 |
| `22` | SSH，藏在 `7024` FRP 代理后 | 外场不要直连家里 `192.168.31.75:22` |

## 6. 30 秒检查顺序

### FTW

1. 监听端口：`8010`、`28080`、`1883`、`8083`。
2. 健康检查：`http://127.0.0.1:8010/api/health`。
3. frps 面板只读 API：`http://127.0.0.1:7500/api/proxy/tcp`，找 `pi-ssh` 状态。
4. 中心库查看最新 GPS 时间、最新扫描批次、`scans_pending` / `gps_pending`。

### Pi

1. 通过 `127.0.0.1:7024` SSH 登录。
2. 服务状态：`frpc`、`airwave-field-scan`、`airwave-edge-sync`、`airwave-web`。
3. 网络地址：`wlan0` 是否在热点网段；确认不是家里 `192.168.31.75`。
4. 本地产物：最新 `scans/scan_*.json`、`/tmp/wifiscan_*.cap`、`pcap_archive/`。

## 7. 易错口径

- `7000` 是 FRP 控制面/token 通道，不是 AirWave 业务数据通道。
- `7024` 是 SSH 隧道，不是 Pi Web `8000`。
- Edge agent 走 WAN HTTPS 在线，不等于 SSH FRP 隧道在线；必须看 frps 面板或 `7024`。
- Pi 在外场热点 IP 是 `172.20.10.x`；家里内网 `192.168.31.75:22` 在外场必然不通。
- GPS 不来自 WiFi 扫描；扫描目标的坐标是观测时刻的观察者位置。
- “端口在监听”不等于健康：还需要应用层响应正常、时间戳新鲜、待传队列清零。
- `28080` 只开放白名单定位/轨迹/WSS，不开放中心管理主页和 edge 管理接口。

## 8. 当前部署备注（2026-12-20）

v0.7.2 文件已推送到 Pi，`airwave-edge-sync`、`airwave-field-scan`、`airwave-web` 已重启并 active；中心 GPS 来源为 `owntracks`，扫描/GPS 待传队列均为 0。当前 Pi 已回到家里内网 `192.168.31.75/24`，LAN SSH `22` 可直连；`pi-ssh` FRP 代理在面板为 offline，属内网 hairpin/回连口径，不能据此判断 Pi 离线。`pcap_archive/` 已按批次持久化；临时 `/tmp/wifiscan_*.cap` 仍会被下一轮扫描覆盖，历史包以归档目录为准。

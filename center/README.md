# AirWave FTW 观测中心

FTW 中心负责汇聚 Pi 边缘节点和手机兼容入口上报的数据，并提供浏览器观测页。它不替代 Pi 本地采集：Pi 断网、手机直连 Pi 或 FTW 不可达时，Pi 仍在本地接收 GPS、写样本库和扫描文件；网络恢复后由边缘 agent 补传。

## 目录与进程

```text
center/
├── server.py                 # FastAPI 中心服务，默认 0.0.0.0:8010
├── db.py                     # SQLite 汇聚库与幂等写入
├── web/index.html            # 节点状态、Leaflet 轨迹、扫描批次页面
├── tls_edge_proxy.py         # 公网定位入口 TLS 终止与 /api/location 白名单反向代理
├── run_center.cmd            # 中心 HTTP 服务无窗口启动脚本
├── run_tls_edge.cmd          # TLS 定位入口无窗口启动脚本
├── start_center_hidden.vbs   # AirWaveCenter 隐藏启动器
├── start_tls_edge_hidden.vbs # AirWaveCenterTLSEdge 隐藏启动器
└── center_data/
    ├── config.json           # Basic Auth、X-Edge-Token、轨迹写入 token、WAN URL
    ├── center.db             # 节点、GPS、扫描批次、同步游标
    ├── center.log            # uvicorn 访问日志
    ├── tls_edge.log          # 公网 TLS 定位代理日志（不记录 query token）
    ├── tls/                  # ftp.hexagonfilm.cn 证书与私钥
    └── scans/<node_id>/      # Pi 上传的原始扫描 JSON
```

Windows 常驻任务名：`AirWaveCenter` 与 `AirWaveCenterTLSEdge`，均在用户登录时启动。

```powershell
Get-ScheduledTask -TaskName AirWaveCenter,AirWaveCenterTLSEdge
Start-ScheduledTask -TaskName AirWaveCenter
Start-ScheduledTask -TaskName AirWaveCenterTLSEdge
Stop-ScheduledTask -TaskName AirWaveCenterTLSEdge
Stop-ScheduledTask -TaskName AirWaveCenter
```

TLS 入口默认监听 `0.0.0.0:28080`，只允许 `POST /api/location` 与 `GET /track`，解密后转发到 `127.0.0.1:8010`；观测主页、配置读取和 edge 同步接口不通过该公网端口暴露。代理写入 `X-Forwarded-For`，中心只在直连对端为本机代理时信任该头。

手动前台调试：

```powershell
cd C:\Users\7950x\Desktop\software i like\AirWave\center
py -3.12 server.py
```

## Pi 边缘 agent

Pi 代码路径：

```text
/home/kali/Desktop/AirWave/edge_sync_agent.py
/home/kali/Desktop/AirWave/library/edge_sync.json
/home/kali/Desktop/AirWave/library/edge_sync_state.json
/home/kali/Desktop/AirWave/library/edge_sync_status.json
/etc/systemd/system/airwave-edge-sync.service
```

服务操作：

```bash
systemctl status airwave-edge-sync
systemctl restart airwave-edge-sync
journalctl -u airwave-edge-sync -n 100 --no-pager
```

`edge_sync_state.json` 保存 GPS SQLite 自增游标、已上传扫描文件的 SHA256/大小/mtime；`edge_sync_status.json` 保存最近一次成功时间、错误、LAN/WAN 探测、待传数量和 NTP 状态。

## HTTP 接口

中心浏览器接口使用 HTTP Basic Auth：

- `GET /`：观测页面。
- `GET /track?token=<track_token>`：iPhone、PC 或任意浏览器的轨迹采集页；也可使用 Basic Auth。
- `GET /api/health`：无需鉴权的健康检查。
- `GET /api/nodes`：节点与边缘 agent 状态。
- `GET /api/location`：当前激活坐标、选择原因和各 GPS 来源状态；观测页左侧状态卡使用该接口。
- `GET /api/gps/samples?hours=24&source=&limit=20000`：GPS 轨迹样本，单次最多返回 20000 条。
- `GET /api/scans?limit=100`：扫描批次元数据。

Pi agent 接口使用请求头 `X-Edge-Token`：

- `POST /api/edge/status`
- `POST /api/edge/gps/batch`
- `POST /api/edge/scans`

手机兼容入口：

- `POST /api/location`：支持现有 Basic Auth、edge token、通用 query token 或受限轨迹 `track_token`，用于手机、浏览器和 PC 第一落点直接写入 FTW。`track_token` 只能打开 `/track` 和写入定位，不能读取观测数据或调用 edge 接口。

## 手机链路与 Pi 读取链路

目标主链路是：

```text
手机 GPS / OwnTracks / GPSLogger
              │
              ▼
      FTW 中心 /api/location
              ▲
              │ 断网恢复后补传 GPS、扫描批次和节点状态
             Pi
```

FTW 复用 Pi 的 `gps` 解析、来源优先级、900 秒跌落、去重、延迟补传和事件口径；中心运行状态位于 `center_data/gps_runtime/`，观测库仍在 `center_data/airwave_center.db`。

Pi 正常不再是手机 GPS 的必经入库点。Pi 边缘 agent 会用 edge token 定期读取 FTW `GET /api/location`，写入 `library/center_location_cache.json`。Pi 页面和扫描落库按设备 GPS 时间比较本地边缘点与中心缓存：中心点更新时使用中心缓存并标记 `center_relay=true`；FTW 不可达或 Pi 本地热点直连产生更新点时继续使用本地坐标，恢复后再补传。该缓存只是读取/断网兜底副本，不是第二份权威库。

Pi 原公网 TLS 写入代理可作为迁移期网关，把 `/api/location` 转发到 FTW；它不再作为目标架构中的 GPS 存储节点。

## 通用浏览器 / PC 轨迹

观测页右上角“设备接入链接”会生成带 `track_token` 的 HTTPS 地址，也可以手工构造：

```text
https://ftp.hexagonfilm.cn:28080/track?token=<track_token>&name=<设备显示名>
```

同一浏览器会生成并持久化独立 `device_id`，因此 iPhone Safari、Windows PC、macOS 等设备不会因同名而合并轨迹。页面使用 `watchPosition` 获取系统定位，按设备定位时间 `ts` 上报；断网或请求失败时最多在 `localStorage` 保留 500 个点，恢复网络或重新打开页面后按批次补传。

上报使用通用 JSON，而不是伪装成 OwnTracks：

```json
{
  "source": "web",
  "lat": 31.31,
  "lon": 121.39,
  "ts": 1797698000,
  "accuracy": 10,
  "alt": 0,
  "device_id": "稳定浏览器设备 ID",
  "tracker_id": "短设备标识",
  "device_name": "iPhone Safari / Windows PC",
  "platform": "iOS / Windows"
}
```

`device_name` 与 `platform` 保存在原始报文中，观测地图弹窗优先显示 `device_name`。`web` 来源优先级为 20，低于 OwnTracks、Overland 和 GPSLogger，只作为通用轨迹接入，不会在专用手机来源新鲜时抢占扫描坐标。

iPhone Safari 对非 localhost 的 HTTP 页面可能拒绝 Geolocation，因此真机接入应使用上述公网 HTTPS 链接；PC 还需要开启操作系统定位服务。浏览器定位精度由系统定位、Wi‑Fi 数据库或 GNSS 决定，不等同于 Pi 空口观测时间。

## 时间口径

必须区分三类时间：

- 设备自身时间：手机 GPS 时间，或未来从无线帧中解析出的 TSF；帧内 TSF 通常是设备/MAC 计时器，不是墙钟上线时间。
- 采集端观测时间：Pi 网卡、驱动或用户态收到帧的系统时间；硬件时间戳可能是 MAC TSF、radiotap TSFT 或驱动快照，需要结合 NTP 同步状态映射。
- 业务推断时间：多次观测合并出的 `first_seen`、`last_seen`、扫描窗口开始/结束时间。

因此现有 AP/STA 的 first/last seen 只能表述为“首次/最后一次被 Pi 观测到”，不能命名为真实上线或离线时间。STA Probe Request 是突发、间歇、随机 MAC 的，未收到帧也不能证明设备离开。后续若细化，字段应使用 `observed_at`、`first_observed_at`、`last_observed_at`、`observation_window_start/end`、`capture_clock_type`、`clock_synced`，而不是 `online_at/offline_at`。

GPS 样本字段：

- `device_ts`：手机或 GPS 设备产生定位的时间，用于轨迹、新鲜度和后续扫描窗口匹配。
- `received_ts`：Pi 或 FTW 收到原始报文的时间；边缘补传时保留 Pi 接收时间。
- `center_received_ts`：FTW 中心最终入库时间。
- `is_backfill`：按既有 900 秒延迟阈值标记的补传点。
- Pi 已配置 systemd-timesyncd：开机校时、失败 10 秒重试、在线轮询 32–300 秒、离线定期保存时间。应用层扫描批次的 `clock_synced/boot_id/monotonic_ts` 可信时钟标记尚未落地。

## 网络入口

FTW 实验室中心本机入口：

```text
手机内网 HTTP -> http://192.168.31.139:8010/api/location
手机内网 HTTPS -> https://192.168.31.139:28080/api/location
Pi agent      -> http://192.168.31.139:8010
```

FTW `28080` TLS 代理已用 `ftp.hexagonfilm.cn` 证书启动。路由器 `airwave_field` 重定向已于 2026-12-20 00:53 切到：

```text
公网 28080 -> 192.168.31.139:28080 -> FTW 127.0.0.1:8010
```

外部 check-host 节点已完成公网 TCP 与 HTTPS 探测；云主机已验证公网 `POST /api/location` Basic Auth 状态包返回 `200 []`，以及 `GET /track?token=...` 返回轨迹页、错误 token 返回 `401`、缺少坐标的合法轨迹写入请求返回 `400`。真实手机蜂窝网络带坐标上报仍以真机实际回调为准。

切流前规则为：

```text
公网 28080 -> 192.168.31.75:18443 -> FTW 127.0.0.1:8010
```

路由器配置备份：

```text
FTW: backups/router_dnat_cut_20261220_005304/firewall.before.txt
路由器: /etc/config/firewall.bak.airwave_20261220_005304
```

回滚 DNAT：

```sh
uci set firewall.airwave_field.dest_ip='192.168.31.75'
uci set firewall.airwave_field.dest_port='18443'
uci commit firewall
fw3 reload
```

Pi 上的 `airwave-field-ingest.service` 与旧规则可作为回滚路径保留。

手机若仍使用旧的 Pi 内网 `:8000/api/location` 地址，Pi 会在 FTW edge 链路健康时把 POST 无状态转发到 FTW；只有 FTW 不可达或返回 5xx 时才在 Pi 本地降级入库，并在恢复后由 edge outbox 补传。新配置应直接使用 FTW 地址，Pi 转发只用于避免旧 App 配置和外场临时热点链路立即失效。

完整外网观测主页 URL 尚未开放：`28080` 只暴露 `POST /api/location` 和受限 `GET /track`，不暴露 `/`、`/api/nodes`、`/api/gps/samples` 或 edge 管理接口；`center_data/config.json` 的 `wan_url` 为空，Pi 页面外网观测灯显示“未配置”，外网跳转按钮禁用。现有 frps `:7000` 是反向隧道控制面，未提供 HTTP vhost；本轮未改动该服务。

## 回滚

Pi 部署前备份目录：

```text
/home/kali/Desktop/AirWave/backups/center_sync_<时间戳>/
```

其中包含旧 `main.py`、`gps/router.py`、哈希，以及当时的 `last_location.json`、`location_sources.json`、`location_events.jsonl`、`location_samples.db` 副本。

回滚代码：

```bash
cd /home/kali/Desktop/AirWave
BK=backups/center_sync_<时间戳>
cp "$BK/main.py.before" main.py
cp "$BK/router.py.before" gps/router.py
sudo systemctl disable --now airwave-edge-sync.service
# 按原方式重启 python3 main.py
```

停用中心同步不会删除 Pi 本地 GPS 库或扫描文件；中心库和 `center_data/scans/` 是附加汇聚数据。

FTW TLS 入口回滚：

```powershell
Stop-ScheduledTask -TaskName AirWaveCenterTLSEdge
Unregister-ScheduledTask -TaskName AirWaveCenterTLSEdge -Confirm:$false
```

若路由器已切到 FTW 后需要恢复 Pi 网关，把 DNAT 目标改回 `192.168.31.75:18443`，并在 Pi 上恢复 `airwave-field-ingest.service` 的原上游配置。

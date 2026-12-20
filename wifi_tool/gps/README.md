# AirWave GPS 模块

本目录是 AirWave 定位接入层，负责协议接收、来源选择、状态持久化、时序样本归档和 HTTP API。现阶段接入组合收敛为 **Pi + iPhone(OwnTracks)**，选源与快照只维护 `owntracks`；旧的 Android/GPSLogger、Overland、浏览器/web、USB GNSS、manual、gpsd、http 等来源已从优先级与选源集中移除（解析层保留对历史报文的兼容识别，不再进入抢选）。服务仍与主程序同进程、同端口运行，Pi 上仍使用 `python3 main.py` 启动。

## 文件职责

| 文件 | 职责 |
|---|---|
| `models.py` | 默认坐标、来源记录、来源标签、优先级、超时阈值和 `LocationModel`。 |
| `storage.py` | `last_location.json`、`location_sources.json`、`location_settings.json`、`location_events.jsonl` 的读写、原子替换和旧事件回填。 |
| `samples.py` | `location_samples.db` SQLite 时序样本库，保存设备采样时间、服务端接收时间、原始报文和去重键；启动时幂等导入旧 JSONL 位置事件。 |
| `registry.py` | 多来源注册、在线状态、按 GPS 采样时间判断新鲜度、优先级、900 秒跌落、锁定模式、补传乱序保护和状态快照。 |
| `parsers.py` | OwnTracks(`_type=location`) 识别，以及批量数组、表单/查询参数和通用 JSON 的解析兼容。 |
| `service.py` | 进程内唯一 `GPSRuntime` 单例，组合时序库、持久化和来源选择，向扫描模块提供统一入口。 |
| `router.py` | `/api/location`、`/api/location/samples`、`/api/location/events`、`/api/location/selection`、`/api/location/ingest-settings`、`/api/edge-sync` FastAPI 路由。 |

`main.py` 只负责创建应用并执行：

```python
app.include_router(gps_router)
```

扫描循环、扫描快照和 `/api/scan/status` 均调用 `gps_service`，不会在 `main.py` 与 `gps` 包中保存两份定位状态。`main.state_lock` 与 GPS runtime 使用同一把 `RLock`。

## 数据文件

默认目录为 `wifi_tool/library/`：

- `last_location.json`：当前选中坐标兼容层。
- `location_sources.json`：各手机/来源独立状态、选择模式、跌落阈值。
- `location_settings.json`：Pi 本地接入开关等运行设置；`http_ingest_enabled=false` 时拒绝手机直接 POST。
- `location_events.jsonl`：OwnTracks 位置、状态包、未识别消息和来源切换等事件。
- `location_samples.db`：有效坐标时序样本，包含 `device_ts`、`received_ts`、延迟、补传标记、设备 ID、精度、触发方式和原始报文；按自然键去重。首次启动新版本时，会把 `location_events.jsonl` 中可解析的历史 `location` 事件幂等导入。

## HTTP API

- `POST /api/location`：接收 OwnTracks 定位报文（含历史通用 JSON 兼容）。
- `GET /api/location`：当前激活坐标、选择原因、阈值和全部来源状态。
- `GET /api/location/samples?start_ts=<epoch>&end_ts=<epoch>&source=owntracks&limit=500&order=asc`：按设备 GPS 时间查询时序样本，`limit` 最大 2000。
- `GET /api/location/events?limit=20`：最近定位协议事件，`limit` 服务端限制为 1–100。
- `POST /api/location/selection`：`{"mode":"priority"}` 或 `{"mode":"lock:owntracks"}`。
- `GET/POST /api/location/ingest-settings`：读取或设置 Pi 局域网 HTTP 直报开关，POST 报文为 `{"enabled":true|false}`；设置持久化在 `library/location_settings.json`。关闭后 `POST /api/location` 返回 `403`，Pi 只从 FTW 拉取中心快照，不接收手机直接写入。
- `GET /api/edge-sync`：读取独立边缘同步 agent 的 `library/edge_sync_status.json`，供 GPS 页面展示 FTW 中心内网/外网链路、GPS 游标、待传扫描和最后错误；agent 未安装时返回 `agent_state=not_installed`。

## FTW 中心同步

`edge_sync_agent.py` 是 Pi 侧独立进程，不参与本机 GPS 选源：

- 从 `library/location_samples.db` 按自增 `id` 增量读取样本并推送到 FTW 中心；
- 上传已完成的 `scans/scan_*.json`，排除频繁改写的 `*.live.json` 和临时文件；
- 周期上报节点、NTP 同步状态、待传队列和 LAN/WAN 探测结果；
- 同步游标保存在 `library/edge_sync_state.json`，运行状态保存在 `library/edge_sync_status.json`，重启后继续补传。

agent 还会读取 FTW 中心当前激活坐标并写入 `library/center_location_cache.json`。`GET /api/location` 在缓存新鲜时优先返回中心快照；扫描落库和 `/api/scan/status` 通过 `effective_scan_location()` 按设备 GPS 时间选择中心缓存或本地边缘坐标，并在使用中心缓存时标记 `center_relay=true`。

局域网上报开关开启且 edge 状态显示 FTW 内网链路健康、最近同步成功时，Pi 的 `POST /api/location` 会用 edge token 把旧手机地址收到的报文无状态转发到 FTW，并原样返回中心响应；只有中心不可达或 5xx 时才在 Pi 本地降级入库，恢复后由 outbox 补传。开关关闭时不执行转发或本地降级写入，只保留 FTW → Pi 的状态读取链路。

Pi 上由 `airwave-edge-sync.service` 管理。中心服务、观测页和数据目录说明见 `center/README.md`。

## 选源口径

优先级数值：

```text
owntracks=100
```

自动模式优先高优先级来源；当前白名单内仅有 `owntracks`。新鲜度和跌落判断使用设备 GPS 采样时间 `ts`，服务端接收时间 `received_ts` 只表示报文到达时间。高优先级来源的 GPS 时间超过 `900` 秒且低优先级来源仍在阈值内时，临时使用新鲜低优先级坐标；当前白名单无低优先级来源时，过期则保留最后已知坐标。`lock:owntracks` 模式在目标来源存在有效坐标时锁定该来源。

设备时间比接收时间旧超过 `900` 秒的报文标记为 `is_backfill=true`；若它比该来源已保存的最新 GPS 点更旧，只进入样本库和事件记录，不覆盖来源卡当前坐标。相同来源、设备、GPS 时间、坐标、精度和触发方式的重试包通过 `dedupe_key` 去重。扫描循环摘要和扫描快照同时保存 `gps_ts` 与 `gps_received_ts`，用于后续按采样时间关联扫描数据。

## 回滚

重构前完整单文件备份位于开发机：

```text
AirWave/backups/gps_refactor_20261219_224926/main.py.before-gps-package
```

Pi 部署前会在：

```text
/home/kali/Desktop/AirWave/backups/gps_refactor_<时间戳>/
/home/kali/Desktop/AirWave/backups/gps_timeseries_<时间戳>/
```

保存远端旧 `main.py`、`gps/` 包和 GPS JSON 数据文件。时序版本新增的 `location_samples.db` 是附加文件，旧代码不读取；仅回滚代码时无需删除该数据库。若同时恢复 JSON 状态，应使用对应备份中的 `library/` 副本，但会丢失备份后新写入的状态。

回滚时停止当前进程，用备份覆盖 `main.py` 与 `gps/`（如需），再按原方式启动 `python3 main.py`。

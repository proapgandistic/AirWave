<div align="center">
  <img src="logo.png" alt="AirWave Logo" width="180" height="180">
  <h1>AirWave</h1>
  <p><strong>WiFi WPA2 安全测试自动化工具</strong></p>
  <p>
    <a href="https://github.com/proapgandistic/AirWave/releases">
      <img src="https://img.shields.io/badge/release-v0.8.0-blue.svg" alt="Release">
    </a>
    <a href="https://github.com/proapgandistic/AirWave/blob/master/LICENSE">
      <img src="https://img.shields.io/badge/license-GPLv3-green.svg" alt="License">
    </a>
    <img src="https://img.shields.io/badge/python-3.9+-yellow.svg" alt="Python">
    <img src="https://img.shields.io/badge/raspberry--pi-4B-red.svg" alt="Raspberry Pi">
    <img src="https://img.shields.io/badge/MT7612U-dual--band-orange.svg" alt="MT7612U">
    <img src="https://img.shields.io/badge/windows-GPU%20node-lightblue.svg" alt="Windows GPU">
  </p>
  <p>
    <a href="#功能特性">功能特性</a> •
    <a href="#架构">架构</a> •
    <a href="#硬件要求">硬件要求</a> •
    <a href="#快速开始">快速开始</a> •
    <a href="#使用说明">使用说明</a> •
    <a href="#版本历史">版本历史</a>
  </p>
</div>

---

WiFi WPA2 安全测试自动化工具。Kali 树莓派负责扫描抓包，FTW 中心库汇聚 GPS 轨迹、AP/STA 目标事件与边缘状态，Windows GPU 节点负责离线破解，全程在浏览器 Web UI 操作。当前版本 **v0.8.0**。

## 功能特性

### 双频扫描
- 支持 2.4G + 5G 双频 WiFi 扫描
- 5G 扫描覆盖非 DFS 与 regulatory 允许的 DFS 52–144 信道；DFS AP 在列表里显示 `5G DFS` 徽标
- 显示信号强度、加密方式、频道、连接用户数
- 点击 AP 查看连接的客户端 MAC 列表
- 实时刷新，扫描过程中数据持续更新
- 历史扫描记录保存与加载

### 中心观测与轨迹匹配
- FTW 中心库按设备时间戳保存 GPS 样本、定位事件和边缘同步状态，服务端接收时间与设备采集时间分开记录
- AP / STA 按首见、末见、探测等目标事件独立建表，每个事件带独立时间戳，并按时间窗匹配最近 GPS 位置
- 观测中心地图提供目标事件图层、AP / 关联 STA / 未关联 STA 筛选、目标弹窗；点位按 RSSI 强度分级着色与半径（强信号绿小圆、弱信号红大圆、无效值灰圈），支持 OSM / 高德 / Google / 百度四底图切换并做坐标偏移修正
- 观测页提供 GPS 数据源选择（自动优先级 / 锁定 iPhone），选源状态持久化到中心并由 Pi edge-sync 拉取联动；当前接入组合收敛为 Pi + iPhone(OwnTracks)
- 边缘 agent 增量上传 GPS 样本与扫描批次；断网待传队列重启后继续补传
- MQTT / WSS 桥接入 OwnTracks 上报，远程命令通道与 HTTP 定位入口分开管理

### 主动 Probe
- 扫描页增加主动 Probe 开关和入口；开关打开即执行一次，完成后自动关闭
- 可留空做广播探测，也可填一个或多个目标 SSID 做定向探测
- 逐信道发送标准 802.11 Probe Request，并从 Probe Response 提取 BSSID、SSID、信道、RSSI
- DFS 52–144 在 regulatory 允许时纳入主动探测；`disabled` / `no IR` 仍跳过并在结果中列出
- 与扫描共用同一块 monitor，单射频下要求先停止被动扫描，避免两个进程抢信道

### 协议 / PMF 检测
- 扫描完成后从 `airodump-ng` 的 pcap 离线解析 Beacon / Probe Response
- 显示 802.11b / g / a / n / ac / ax / be（依据 ERP、HT、VHT、HE、EHT IE）
- 显示 PMF：`required` / `capable` / `none` / `unknown`
- 协议和 PMF 写入 WiFi 资源库，并在资产页的抓包文件行同步显示

### 实验室
- 一级标签「实验室」，按能力拆分为独立卡片；每张卡片有名称、描述、目标要求和实现状态，点击进入该能力自己的参数、实时计数和结果评估界面
- 被动观测：只接收，不发送任何帧；运行中每秒刷新 Beacon、Probe Response、Deauth、Disassoc、Action、RTS/CTS/ACK、BAR/BA、PS-Poll 计数
- 主动注入按能力独立操作：Probe Request、Probe Response、Deauth、Disassoc、Beacon、Beacon Flood、CSA Beacon、CSA Action、Quiet、TIM、RTS、CTS、ACK、BAR、BA、PS-Poll、DELBA、Airpwn（仅开放网）、PrInS（不可用）
- Beacon Flood 使用独立 SSID 列表和发送速率，不需要目标 AP；实时显示发送数、唯一 BSSID、唯一 SSID、实际 fps 和失败数
- Beacon Flood 内置 9 组场景预设：公共热点、咖啡/快餐、机场、商场、酒店、企业办公、中文 SSID、2.4G 压力、5G 压力；选择预设一次性填入 SSID、信道、速率、随机 BSSID 和持续时间
- 每张能力卡片直接标注运行条件：无 AP/STA 要求、需 AP、需 AP + STA、STA 可选、支持 DFS、需 BA/AID 上下文、仅开放网、需 SDR 等
- 参数名和按钮提供悬停说明，包含信道推荐（2.4G 1/6/11，5G 36/149 等）、持续时间和发送速率建议

#### 实验室帧注入能力对照表

| 方法 | 帧类型 | 状态 | 实测发送 | 关键边界 |
|---|---|---|---|---|
| Probe Request | 管理帧 subtype 4 | 已实现 | 3/3 | 可广播；Probe Response 由目标 AP 决定 |
| Probe Response 伪造 | 管理帧 subtype 5 | 已实现 | 3/3 | 需要目标 STA 或广播；客户端是否接受另说 |
| Deauth | 管理帧 subtype 12 | 已实现 | 3/3 | 可填 STA；留空广播；PMF required 会忽略 |
| Disassoc | 管理帧 subtype 10 | 已实现 | 3/3 | 同上 |
| Beacon 伪造 | 管理帧 subtype 8 | 已实现 | 3/3 | 前关联帧；不依赖密钥，但客户端可能校验 |
| Beacon Flood | 管理帧 subtype 8 × 多 SSID/随机 BSSID | 已实现 | 3/3 | 广播大量伪造 AP；输出唯一 BSSID/SSID、实际帧率、失败率 |
| CSA Beacon | Beacon + CSA IE | 已实现 | 3/3 | PMF required 会保护；客户端需解析 CSA |
| CSA Action | Spectrum Management Action | 已实现 | 3/3 | PMF required 会保护；需要目标 STA |
| Quiet Beacon | Beacon + Quiet IE | 已实现 | 3/3 | 依赖客户端解析；IE 已修正为 6 字节 |
| TIM Beacon | Beacon + TIM IE | 已实现 | 3/3 | 依赖客户端解析；不等于真正缓存数据 |
| RTS | 控制帧 subtype 11 | 已实现 | 3/3 | 需 SIFS 时序；单帧 NAV 最长 32767 µs |
| CTS | 控制帧 subtype 12 | 已实现 | 3/3 | 可做 CTS-to-self NAV；需时序 |
| ACK | 控制帧 subtype 13 | 已实现 | 3/3 | 需 SIFS 时序；伪造 ACK 不建立关联 |
| BAR | 控制帧 subtype 8 | 已实现 | 3/3 | 需要有效 SN/BA 上下文，空帧不一定生效 |
| BA | 控制帧 subtype 9 | 已实现 | 3/3 | 需要有效 SN/BA 上下文，空帧不一定生效 |
| PS-Poll | 控制帧 subtype 10 | 已实现 | 3/3 | 需要有效 AID/关联上下文；AP 可能忽略 |
| DELBA | Action/Raw 兼容帧 | 已实现但格式未验证 | 3/3 | 不同厂商格式不同；不能保证 AP 接受 |
| Airpwn HTTP 响应 | 数据帧 + LLC/SNAP/IP/TCP | 部分实现 | 3/3 | 只构造并发送响应；未实现请求嗅探/抢答；仅开放网 |
| PrInS | PHY preamble | 不可用 | 0（立即报错） | 需要 SDR；MT7612U 不支持 |

> 实测口径：在 `wlan1mon`、CH7、伪 BSSID `02:00:00:00:00:01`、伪 STA `00:11:22:33:44:55` 下每个方法发送 3 帧；`sent` 为 raw socket 写入成功，不代表空口一定被接收，也不代表目标设备一定响应。

#### 能力编号与应用场景（工程状态）

| 编号 | 功能 | 应用场景 | 当前状态 |
|---|---|---|---|
| F01 | 2.4G 信道 1–11 扫描/注入 | 家用路由器、IoT、旧终端、穿墙要求高的近距离审计 | 完成 |
| F02 | 2.4G 信道 12–14 | 国内环境避开 1/6/11 拥挤信道；CN regulatory 下使用 12–13 | 部分 |
| F03 | 5G 非 DFS 信道 36–48、149–165 | 低干扰、近距离、高吞吐 AP 的扫描与帧测试 | 完成 |
| F04 | 5G DFS 信道 52–144（按 regulatory） | 企业、机场、园区、室外 5G 覆盖；雷达共存环境下的被动/主动测试 | 已支持（受监管/雷达检测限制） |
| F05 | HT20 / HT40 | 2.4G/5G 40 MHz 网络的吞吐、干扰和稳定性测试 | 已支持（宽度实测 + 发射基线） |
| F06 | VHT20/40/80，80 MHz | 5G 高清视频、企业 AP、高吞吐链路的带宽测试 | 已支持（宽度实测 + 发射基线；VHT20/40 与 HT 同宽） |
| F07 | 2x2 MIMO、MCS0–9、STBC/LDPC/SGI | 多流吞吐、MCS 阶梯、链路稳定性与天线测试 | 未开发 |
| F08 | Monitor 模式 | 被动抓包、空口帧统计、客户端/Probe 资产发现 | 完成 |
| F09 | 管理/控制/数据帧基础注入 | 实验室帧级测试、Deauth/Probe/Beacon 等无凭据验证 | 完成 |
| F10 | AP 模式 / SoftAP | 户外临时热点、CN AP、无路由器环境下的 Web UI 接入 | 未开发 |
| F11 | AP/VLAN、IBSS、Mesh、P2P | 多 SSID、自组网、Mesh、P2P 直连场景测试 | 未开发 |
| F12 | 多虚拟接口（同信道，total ≤ 2） | AP + monitor 同信道边开热点边抓包 | 部分 |
| F13 | Channel Switch / remain-on-channel | CSA 信道迁移、客户端跟随、信道切换行为测试 | 部分 |
| F14 | SAE / WPA3 | WPA3 网络兼容性、SAE 握手与过渡模式测试 | 部分 |
| F15 | WPS | WPS 开启/锁定检测、PIN 风险评估与授权测试 | 部分 |
| F16 | 802.11ax / 802.11be 发射 | 只能被动识别 ax/be AP；本机不能以 ax/be 模式发射 | 硬件不支持 |
| F17 | 6 GHz | 6 GHz 资产识别与测试；本机无 6 GHz 射频 | 硬件不支持 |
| F18 | 160 MHz / 80+80 | 160 MHz 高吞吐链路测试；本机不支持 | 硬件不支持 |
| F19 | PrInS / PHY preamble | SDR/PHY 层 preamble 研究；本机不支持 | 硬件不支持 |
| F20 | Airpwn HTTP 响应 | 开放网门户、HTTP 响应注入与客户端行为测试 | 部分 |

#### 红队能力矩阵

按红队视角重排的同一组能力。表格只列阶段、目标面、前置和可验证结果，操作步骤不在这里展开。

| 编号 | 红队阶段 | 能力 | 目标面 | 前置条件 | 可验证结果 | 状态 |
|---|---|---|---|---|---|---|
| F01 | 侦察 | 2.4G 扫描/帧注入 | 家用路由器、IoT、旧终端 | monitor + 2.4G 射频 | AP/客户端入库、tx_log | 可执行 |
| F02 | 侦察 | 2.4G 12–14 信道 | 国内拥挤环境、CN regulatory | monitor + CN 允许 | 扫描结果、信道覆盖 | 部分 |
| F03 | 侦察 | 5G 非 DFS 扫描/注入 | 低干扰、高吞吐 AP | monitor + 5G 射频 | AP/客户端入库、tx_log | 可执行 |
| F04 | 侦察/扰动 | 5G DFS 52–144 | 企业、园区、机场、室外 | regulatory 允许 + 雷达检测 | 扫描/发送结果、DFS 标记 | 受监管限制 |
| F05 | 链路评估 | HT20 / HT40 | 40 MHz 网络、干扰/稳定性 | monitor + 目标信道 | 实际 width/center、pps、raw Mbps | 可执行 |
| F06 | 链路评估 | VHT20/40/80 | 5G 高吞吐、视频/企业 AP | monitor + 5G 信道 | 实际 width/center、VHT80 实测 | 可执行（宽度层） |
| F07 | 链路评估 | 2x2 MIMO、MCS 阶梯 | 多流吞吐、天线/速率 | AP+STA 关联 | station dump、吞吐曲线 | 未开发 |
| F08 | 侦察 | Monitor 被动监听 | 空口、客户端/Probe | monitor | 帧统计、资产/客户端发现 | 可执行 |
| F09 | 无凭据注入 | 管理/控制/数据帧 | PMF 缺失、客户端状态机 | monitor + BSSID/STA | 写入成功/失败、客户端行为 | 可执行 |
| F10 | 伪装 | SoftAP / Evil Twin | 开放/弱配置网络、门户 | AP 模式 | 伪造 SSID、客户端关联 | 未开发 |
| F11 | 拓扑 | AP/VLAN、IBSS、Mesh、P2P | 多 SSID、自组网、直连 | 驱动接口组合 | 接口/拓扑、关联结果 | 未开发 |
| F12 | 伪装/侦听 | 多虚拟接口同信道 | AP+monitor 并行 | total ≤ 2 | 同信道抓包、AP 可见性 | 部分 |
| F13 | 扰动 | CSA 信道迁移 | 客户端跟随、切换行为 | PMF/CSA 解析 | CSA 帧、客户端切信道 | 部分 |
| F14 | 凭据面 | SAE / WPA3 | WPA3、过渡模式 | 驱动 SAE、目标支持 | 认证/握手结果 | 部分 |
| F15 | 凭据面 | WPS | WPS 开放/锁定、PIN | reaver/bully、目标开启 WPS | WPS 信息、尝试结果 | 部分 |
| F16 | 硬件边界 | 802.11ax / be 发射 | 新一代 AP | ax/be 射频 | 仅能被动识别 | 不支持 |
| F17 | 硬件边界 | 6 GHz | 6E/7 网络 | 6 GHz 射频 | 无法扫描/注入 | 不支持 |
| F18 | 硬件边界 | 160 MHz / 80+80 | 超高吞吐链路 | 160 MHz 射频 | 无法配置 | 不支持 |
| F19 | 硬件边界 | PrInS / PHY preamble | PHY 层 preamble | SDR | 不可验证 | 不支持 |
| F20 | 无凭据注入 | Airpwn HTTP 响应 | 开放网、门户、HTTP | 嗅探 HTTP 请求 | 响应注入、客户端行为 | 部分 |

**红队杀伤链归类**

- 侦察与资产：F01–F08
- 无凭据扰动/伪装：F09–F13、F20
- 凭据面：F14–F15
- 链路与物理边界：F05–F07、F16–F19

当前真正可执行的红队动作集中在 F01–F09、F13、F20；F10–F12、F14–F15 仍属部分；F16–F19 受 MT7612U 硬件限制。


**F05/F06 实测口径（v0.6.24，实验室 → PHY 带宽测试）**

默认 CH36，每个模式发 300 帧 Probe Request；表格读取 `iw dev info` 的实际 `width`、`center1`，并记录发送成功/失败、pps 和 raw Mbps。最近一次实测：

| 模式 | 实际宽度 | 中心频率 | 发送/失败 | pps | raw Mbps |
|---|---:|---:|---:|---:|---:|
| HT20 | 20 MHz | 5180 MHz | 300 / 0 | 43,123.9 | 11.73 |
| HT40+ | 40 MHz | 5190 MHz | 300 / 0 | 50,891.8 | 13.84 |
| VHT20 | 20 MHz | 5180 MHz | 300 / 0 | 25,850.5 | 7.03 |
| VHT40 | 40 MHz | 5190 MHz | 300 / 0 | 47,748.6 | 12.99 |
| VHT80 | 80 MHz | 5210 MHz | 300 / 0 | 31,405.2 | 8.54 |

这组数据只证明 monitor 射频宽度和 raw 注入链路；VHT20/40 与 HT20/40 同宽，VHT80 单独验证 80 MHz。端到端 TCP 吞吐还需要 AP+STA 关联后跑 iperf3，不能把 raw pps 当作链路吞吐。

**Radar detection 状态（v0.6.25）**

扫描页和实验室 PHY 卡片新增实时状态，数据来自 `/api/radar/status`：

| 字段 | 来源 | 显示 |
|---|---|---|
| radar detection 支持 | `iw phy <phy> info` 的 `(radar detection)` 标记 | `RADAR: 支持 · 16 DFS` |
| DFS 信道列表 | 同上，解析 `MHz [ch]` | 悬浮提示/实验室卡片列出 52–144 |
| 当前信道是否 DFS | `iw dev <mon> info` 的 `channel` | `当前 CH100 DFS` 或 `非 DFS` |
| 最近雷达事件 | `sudo -n dmesg` 中匹配 `radar` 的日志 | `RADAR: 事件 N`，红色；无事件显示“未发现” |

当前 Pi 的 `wlan1mon / phy1` 状态：支持 16 个 radar detection 信道（52、56、60、64、100、104、108、112、116、120、124、128、132、136、140、144）；当前 CH3 非 DFS；内核日志未发现雷达事件。该状态只反映网卡/驱动与内核日志，不等于完成了 DFS CAC 或真实雷达回波检测。


### 自动攻击
- 自动 deauth 强制客户端重连，抓取 EAPOL 四次握手
- 自动转换为 hc22000 哈希格式
- 支持 4 种 Hashcat 攻击模式：
  - 掩码暴力破解（-a 3）
  - 字典攻击（-a 0）
  - 字典 + 掩码混合（-a 6）
  - 掩码 + 字典混合（-a 7）
- 字典按长度和字符集预切分，快速定位
- 实时显示 Hashcat 进度、速度、ETA

### 多网卡适配
- 启动时自动识别所有无线网卡
- 支持选择哪块网卡做 monitor 模式
- 支持自动配置 NetworkManager，不影响日常使用
- 适配 MediaTek MT7612 等主流支持 monitor mode 的网卡

### Windows 离线破解
- 哈希通过 SSH 上传到 Windows 节点
- 利用 NVIDIA GPU 加速破解
- 支持随时添加多台计算节点
- 即使节点离线，也可以手动拷贝哈希文件去破解

### 资产与记录
- 抓到的握手包自动归档，按 SSID + BSSID 命名
- 已破解的 WiFi 自动记录到已知列表
- 所有数据持久化存储，重启不丢失

## 架构

```text
┌──────────────────┐  GPS / OwnTracks MQTT/WSS  ┌────────────────────────────┐
│ iPhone(OwnTracks) │ ──────────────────────────> │ FTW 中心观测中心            │
│ 采集器定位轨迹     │                            │ SQLite · GPS 时序库 · 事件表 │
└──────────────────┘                            │ FastAPI 观测页 / TLS 边缘   │
                                                └───────────────┬────────────┘
┌──────────────────┐  HTTP / Edge token 增量同步 ┌───────────────┴────────────┐
│ 树莓派 Kali 边缘  │ ──────────────────────────> │ 中心库与目标事件归档         │
│ airodump / wash  │ <────────────────────────── │ 边缘状态 / 待传队列 / 健康  │
│ MT7612U monitor  │                            └───────────────┬────────────┘
└──────────────────┘                                          │
        │ 哈希上传 + 结果回传                                  │
        ▼                                        ┌─────────────┴────────────┐
┌──────────────────┐                             │ Windows GPU 计算节点      │
│ 目标 WiFi AP/STA  │                             │ Hashcat 6.2.6 · CUDA     │
└──────────────────┘                             └────────────────────────────┘
```

口径说明：地图上的坐标是采集者（Pi / 手机）听到目标时的观察者位置，不代表 AP 或 STA 的物理安装位置；随机 MAC、Probe Request 和未关联 STA 不能直接等同人数。

## Agent 链路清单

外场采集排障前先读 [`docs/AGENT_LINK_CHECKLIST.md`](docs/AGENT_LINK_CHECKLIST.md)：清单分别列出 GPS/OwnTracks/WSS、Pi 扫描边缘同步、FRP 7024 SSH 隧道、FTW/Pi 端口和 30 秒检查顺序。总手册对应 `devstuff/for_agent/README.md` §9.13。

## 硬件要求

| 设备 | 要求 |
|------|------|
| 抓包设备 | 树莓派 4/5，运行 Kali Linux |
| WiFi 网卡 | MediaTek MT7612U 或其他支持 monitor mode 的双频网卡 |
| 破解设备 | Windows 10/11 + NVIDIA GPU（推荐 RTX 30 系列以上） |
| 网络 | 局域网互通（Kali 和 Windows 在同一网段） |

## 快速开始

### 1. Kali 端部署

```bash
# 安装依赖
sudo apt update
sudo apt install python3 python3-pip aircrack-ng hcxtools -y
pip3 install fastapi uvicorn

# 克隆项目
git clone https://github.com/proapgandistic/AirWave.git
cd AirWave
```

### 2. Windows 端准备

1. 解压项目自带的 `hashcat-6.2.6-windows-gpu-node.7z`
2. 启用 OpenSSH Server
3. 配置 SSH 免密登录

### 3. 启动 AirWave

**方式一：桌面双击（推荐）**
双击桌面的 `AirWave.desktop` 图标。启动向导会引导你：
1. 选择 monitor 网卡
2. 选择是否关闭 NetworkManager
3. 启动 Web 服务

**方式二：命令行**
```bash
./airwave-launcher.sh
```

### 4. Web 端配置

浏览器访问 `http://<Kali-IP>:8000`，在「配置」页面填写：
- Windows 计算节点 IP
- SSH 用户名密码
- Hashcat 路径

## 配套工具

### WiFi 连接管理
当 NetworkManager 被关闭（为了 monitor 模式）时，用这个工具手动连接 WiFi：
- 双击 `WiFi连接管理.desktop`
- 从列表选择要连接的 WiFi
- 输入密码即可连接

### AP 热点模式
当户外没有路由器时，运行这个工具让树莓派自己当 WiFi 热点：
- 双击 `开启WiFi热点模式.desktop`
- 手机或其他设备可以直接连接树莓派的热点
- 通过 `http://100.100.100.1:8000` 访问 AirWave Web UI

## 使用说明

### 扫描
1. 打开「扫描」页面
2. 点击「开始扫描」
3. 等待发现目标 AP
4. 点击 AP 行展开查看客户端列表

### 抓包攻击
1. 选中目标 AP
2. 点击「开始攻击」
3. 等待自动 deauth + 抓握手
4. 抓到握手后自动上传到 Windows 破解

### 字典攻击
1. 打开「资产」页面
2. 找到要破解的 .hc22000 文件
3. 点击「加载」跳到攻击页面
4. 选择字典文件和攻击模式
5. 点击「开始」

## 项目结构

```text
AirWave/
├── VERSION                  # 发布版本号
├── README.md / CAPABILITY_MATRIX.md
├── docs/                    # Agent 链路清单、外场截图与补充说明
├── center/                  # FTW 中心观测服务、SQLite 入库、TLS 边缘、MQTT 桥、观测页
│   ├── server.py / db.py / mqtt_bridge.py / tls_edge_proxy.py
│   ├── web/                 # 观测中心（多底图地图、RSSI 气泡、选源）
│   └── vendor/paho/         # 内置 MQTT 客户端依赖
├── wifi_tool/               # Pi / Kali 边缘扫描、GPS 包、注入实验室、edge agent
│   ├── main.py / field_scan_loop.py / edge_sync_agent.py
│   ├── gps/                 # 定位样本、事件、增量游标与路由
│   └── *.service            # systemd 常驻服务模板
├── tools/                   # Pi 同步、字段写入代理、引导脚本
├── mqtt/                    # OwnTracks MQTT/WSS 配置生成、命令发布与自检脚本
├── configs/                 # 本地设备配置示例目录；含口令的 .otrc 不入库
├── center/center_data/      # 运行时库、TLS 证书私钥、MQTT 配置；Git 忽略
├── field_runs/              # 外场扫描、GPX/CSV/PCAP 回收产物；Git 忽略
└── backups/                 # 历史本地快照与离线备份；Git 忽略
```

## 版本历史

### v0.8.0 (2026-12-20)
- 观测中心地图：新增 OSM / 高德 / Google / 百度四底图右上角切换，按 WGS-84 / GCJ-02 / BD-09 做坐标换算；修复滚轮穿越 UI 面板的层级滚动问题，保留用户手动缩放与平移，自动刷新不再把视口拉回原始边界
- 目标点位按 RSSI 强度分级：≥-55 dBm 绿/14m、-67~-55 dBm 青/30m、≤-67 dBm 红/58m，无效值归灰圈；外圈为地理半径、内圈为屏幕标记，弹窗附强度徽标；轨迹散点抽稀并默认不绑 tooltip，改善大数量下的卡顿
- 观测页新增 GPS 数据源选择（自动优先级 / 锁定 iPhone），`POST /api/location/selection` 持久化，Pi edge-sync 每轮拉取中心快照联动
- 接入组合收敛为 Pi + iPhone(OwnTracks)：下线 Android/GPSLogger、Overland、浏览器/PC 轨迹、USB GNSS、manual/gpsd/http 等来源与 `/track` 接入页；中心查询与选源默认只取 `owntracks`，历史库残留旧来源不进入地图与抢选
- 中心/边缘/代理版本号、`VERSION`、Web 标题与能力对照表统一为 v0.8.0；edge agent 版本 `edge-sync-1.2`

### v0.7.2 (2026-12-20)
- 新增 `docs/AGENT_LINK_CHECKLIST.md`：固定 FRP 控制面、SSH 代理、GPS/OwnTracks/WSS、Pi 扫描边缘同步、中心入库之间的口径与端口检查顺序
- 总手册 `devstuff/for_agent/README.md` §9.13 同步同一清单，避免后续 Agent 把 7000 控制面、7024 SSH 隧道、8000 Pi Web、28080 业务边缘混为一条通道

### v0.7.1 (2026-12-20)
- 连续扫描循环在每轮结束后把 `/tmp/wifiscan_bg-*.cap`、`/tmp/wifiscan_a-*.cap`、`/tmp/wifiscan_tool-*.cap` 复制到 `pcap_archive/<批次时间戳>/`，避免下一轮清理临时包时丢失本轮抓包
- 归档钩子失败只记录日志，不中断扫描；Pi 通道恢复后随 `pi_sync.py` 同步到边缘设备并重启扫描服务验收

### v0.7.0 (2026-12-20)
- 中心库新增目标级 `scan_target_events`：AP、关联 STA、未关联 STA 按首见/末见/探测等事件独立记录时间戳，并按时间窗匹配最近 GPS 位置
- 观测中心地图新增目标事件图层、类型筛选、目标弹窗；设备 GPS 样本、定位事件、延迟补传和边缘状态分开展示
- 抽离 GPS 时序样本库与增量导入游标；重启后按字节偏移继续入库，避免新进程重放全量历史 JSONL 并触发 SD 卡 fsync 阻塞
- 边缘 agent 增量上传 GPS 样本与扫描批次，保留断网待传队列、健康探测和 LAN/WAN 端点切换状态
- 接入 OwnTracks MQTT/WSS 桥与远程命令通道；HTTP 定位入口、MQTT 桥、TLS 边缘代理分模块管理
- 回收 PCAP 解析为“帧—角色—MAC”长表并按帧时间插值匹配 GPS；当前 DLT 105 原始 802.11 包不含 radiotap RSSI，信号强度仍以 airodump 汇总为准
- 中心/边缘/代理服务版本号、`VERSION`、Web 标题和能力对照表统一为 v0.7.0；运行时数据库、轨迹、私钥、口令、抓包和历史快照留在本地离线备份，不进入 Git

### v0.6.44 (2026-12-10)
- 同信道评估新增「占空比引擎」：长帧 1Mbps（默认）、CTS-NAV、RTS-NAV、mdk4 Beacon 对比
- 长帧改用 `pcap_inject` 注入，250B 不节流发送实测约 503fps、理论占空 100%，突破 scapy raw socket 约 270pps 上限
- 评估结果新增 `occupancy.fps / airtime_pct / nav_coverage_pct`；UI 默认选中「长帧 1Mbps」
- CH7 实测：90% 估算占空下目标 AP Beacon 仍 9.6/s、Ping 0% 丢失；CTS/RTS NAV 覆盖 100% 同样未压制，判定该 AP 的 Beacon 不受 NAV 约束

### v0.6.43 (2026-12-10)
- 新增实验室能力卡片「同信道压制评估」：目标信道先抓基线 Beacon，再用 mdk4 压制，最后抓恢复段
- 输出基线 / 压制中 / 恢复后的 Beacon 速率、目标 AP Beacon 丢失率、信道内唯一 BSSID 数，并给出“是否仍在发 Beacon”判定
- 修正 MT7612U 监听模式必须显式 `HT20` 才能收到 Beacon 的问题；no-HT 下 `tcpdump` 会 0 包
- 同信道评估支持手填目标 BSSID；留空时只统计信道占用，不做 AP 存活判定
- 评估接口：`POST /api/lab/assess/start`、`GET /api/lab/assess/status`、`POST /api/lab/assess/stop`

### v0.6.42 (2026-12-10)
- Beacon Flood 新增“随机信道”：每次启动从 2.4G/5G 非 DFS 信道中随机选择一个；单射频仍不能多信道同时发射
- 明确实验室信道模型：可选择任意单个信道注入，也可随机选一个信道；信道轮询会牺牲单信道占空比
- 实验室仍只提供发送侧指标，不内置 AP 可用性判定；要判断 AP 是否受影响，需要第二台设备测 Ping/吞吐/关联成功率或 AP Beacon 丢失率

### v0.6.41 (2026-12-10)
- Beacon Flood 增加实时指标：实际帧/秒、发送侧唯一 SSID/秒、单 SSID 刷新周期，运行中每 0.25 秒更新
- 修正 mdk4 长任务被内部 120 秒上限截断的问题，现按用户设置的 5–3600 秒运行
- 修正主动 Probe 的 Probe Response 解析：先跳过 12 字节固定字段（timestamp 8 + beacon interval 2 + capability 2），再解析 SSID IE，避免把 capability 误当 IE
- 主动 Probe 轮数改为按时长铺满（约 0.9 秒/轮），不再固定 60 轮封顶，长时间探测不会提前结束

### v0.6.40 (2026-12-10)
- Beacon Flood 持续时间改为可自定义：**5–3600 秒**，默认 300 秒；快捷按钮增加 300s、600s
- 新增实验室“停止”按钮和 `POST /api/lab/stop`，长时间任务可随时终止，并保留已发送计数与样本
- 后端主动任务支持中断；被动观测同样响应停止
- 修正前端时长上限校验，避免输入超过 3600 秒后倒计时与后端不一致

### v0.6.39 (2026-12-10)
- 公开 SSID 数据集从 500 条扩到 **2,000 条**，全部为 WiGLE 实际采集且带 WPA/RSN 记录的加密网络名称
- Beacon Flood 默认导入 **500 条**，数量上限从 200 提升到 **2,000**
- 默认发送速率从 100 提升到 **1000 帧/秒**，与规模匹配
- mdk4 引擎增加 `-m`（真实厂商 OUI）与 `-b g`（54Mbit），减少全开放、全随机 MAC 的“一眼假”
- 随机 SSID 生成器上限同步提升到 2,000

### v0.6.38 (2026-12-10)
- 新增公开 WiFi SSID 数据集：从 Kaggle 的 WiGLE War Driving 导出（South King County, WA, 2023-04）筛选 500 个真实且带 WPA/WPA2/WPA3 加密记录的 SSID，随包携带并附来源
- Beacon Flood 默认从公开库导入真实 SSID，不再默认使用本机资源库或随机生成器
- 新增“公开库 SSID”按钮；原“导入真实 SSID”改为“本机扫描 SSID”，两种来源可手动切换
- 公开库按名称前缀限流选取，避免 `XFINITY`、`NETGEAR` 等同一前缀占满列表

### v0.6.37 (2026-12-10)
- Beacon Flood 默认优先导入真实采样 SSID：从当前扫描状态和历史 WiFi 资源库合并、去重、按信号强度排序，最多 200 个
- 新增“导入真实 SSID”按钮，可手动重新导入；随机生成器保留为没有采样数据时的兜底
- Scapy 伪造 Beacon 按 SSID 稳定分配 WPA2 / WPA2+WPA3 混合 / WPA3 安全类型，写入 RSN IE 和 Privacy 位，不再全部是开放热点
- mdk4 引擎的 `-w` 参数从 `n` 改为 `a`，输出 WPA2-AES Beacon

### v0.6.36 (2026-12-10)
- 实验室信道改为下拉选择，覆盖 2.4G CH1–13、5G 非 DFS CH36–165，并加入 5G DFS CH52–64 / CH100–144
- 增加“DFS 52–144”按钮开关：默认打开，关闭后隐藏 DFS 选项并自动从 DFS 信道退回 CH36
- 选择目标 AP 时若其信道属于 DFS，会自动打开开关并选中该信道

### v0.6.35 (2026-12-10)
- Beacon Flood 增加纯随机 SSID 生成器：用户可填 1–200 个，点击“生成随机 SSID”生成一批不重复名称
- 名称混合运营商/路由器品牌、英文形容词+名词、随机十六进制、中文热点，避免测试表里全是 `AirWave-Flood-001` 这类无意义编号
- 默认 100 个随机 SSID、CH6、60 秒；每次点击重新生成一批，生成后仍可手动编辑或选择场景预设

### v0.6.34 (2026-12-09)
- Scapy Beacon Flood 预构建每个 SSID 的完整帧，循环里只做 socket.send；实测从约 84 fps 提升到约 210–214 fps
- SSID 发送顺序改为“每轮随机重排、一轮内全部发到”，既避免固定顺序与客户端扫描驻留形成固定相位，也避免随机选择造成个别 SSID 长时间饥饿
- 外部验证：Pi 板载 `wlan0` 在注入期间执行 `iw scan duration 300 freq 2437`，Scapy 引擎累计看到 19/20 个 `AirWave-PRE-*` SSID，mdk4 引擎累计看到 20/20 个 `AirWave-MDK20-*` SSID
- 单次扫描只能看到一部分是客户端信道驻留时间决定的；客户端列表需要多轮扫描缓存，发送期间保持 WiFi 列表打开

### v0.6.33 (2026-12-09)
- 修复 Beacon Flood 的帧数上限：旧逻辑把 `count` 固定为 `seconds × 20`，100 fps 时实际只发 6 秒左右就停，客户端来不及缓存；Beacon Flood 改为按持续时间发送，不再受 `count` 截断
- Scapy 引擎改为复用同一个 L2 socket，不再每帧 `sendp()` 新建 socket；实测从约 12–17 fps 提升到 80+ fps
- Beacon Flood 默认持续时间改为 60 秒，压力预设同步为 60 秒；发送期间保持 WiFi 列表打开，停发后客户端会移除伪造 AP
- 外部验证：用 Pi 板载 `wlan0` 在 `wlan1mon` 注入期间执行 `iw scan`，能抓到 `AirWave-*` 的 SSID/BSSID/CH6/信号强度，确认帧真实上空口
- mdk4 结果中的 `unique_bssids` 是 stdout 实际观测值，不是估算总数

### v0.6.32 (2026-12-09)
- Beacon Flood 增加“发送引擎”选择：Scapy（应用内构造、每个 SSID 固定 BSSID、可逐帧核对）与 mdk4（系统 mdk4 引擎、逐包随机 BSSID、更接近真实工具行为）
- `LabStartModel` 增加 `engine` 字段；`lab_inject.py` 增加 `--engine`，由后端把选择传给发送 helper
- mdk4 输出为 `\r` 刷新，helper 用后台线程按 `\r/\n` 切分，实时解析 `Packets sent`、`Current MAC`、`with SSID`
- mdk4 结果列表按请求的 SSID 补齐到完整数量；未从 stdout 观测到的 BSSID 标记为“展示补样”，避免用户看到少于 100 行的空列表
- 实验室结果摘要与扫描页 `LAB FLOOD` 列表显示当前引擎，并标注 mdk4 的补样数量

### v0.6.31 (2026-12-09)
- Beacon Flood 改为每个 SSID 固定一个 BSSID；之前每帧随机 MAC，客户端会把每个 Beacon 当成只出现一次的瞬态 AP，扫描列表无法稳定显示
- Beacon 补齐 TIM、ERP、Extended Supported Rates IE；此前只有 SSID/Supported Rates/DS，部分 Windows 无线栈会判为不完整 Beacon
- Beacon Flood 默认持续时间改为 30 秒，上限 120 秒；客户端扫描周期通常需要更长的连续广播
- 扫描页的 `LAB FLOOD` 列表已验证可渲染 100 行，`AirWave-Flood-001..100` 均可见
- 对照验证：`mdk4` 4.2 已安装在 Pi，但当前应用未调用 mdk4，仍由 Scapy `RadioTap/Dot11/Dot11Beacon/sendp` 实现；mdk4 仅用于空口对照

### v0.6.30 (2026-12-09)
- 修正 Beacon Flood 的 capability 编码：`0x0411` 经 Scapy 编成线上 `0x1104`（被 tcpdump 识别为 IBSS），改为 `0x0021` 后成为开放 ESS AP，airodump 可正常列出
- Beacon Flood 默认预设升级为 100 个不同 SSID（2.4G CH6 / 5G CH36 两组压力预设），SSID 输入框扩大
- 实验室 Beacon Flood 结果页新增“已写入空口的伪造 AP”列表，逐行显示 SSID/BSSID/信道，最多 100 条
- Beacon Flood 完成后把发送样本同步到扫描页，标记 `LAB FLOOD`，无需额外扫描即可看到发送侧列表；该列表不代表客户端一定显示
- 实测：100 SSID / CH6 / 30 fps，12 秒发送 231 帧；airodump 并发抓到 100 个唯一 `AirWave-Flood-001..100`，隐私列 `OPN`

### v0.6.29 (2026-12-09)
- 每张能力卡片新增运行条件标签：无 AP/STA 要求、需 AP、需 AP + STA、STA 可选、支持 DFS、需 BA 上下文、仅开放网、需 SDR
- 详情页显示同一组条件标签，目标 AP/目标 STA 的“必选/可选”标记由条件驱动
- 修正 Probe Request 被误判为需要目标 AP；RTS/CTS/ACK 标为 AP/STA 可选
- CSA Action、BAR/BA、PS-Poll、DELBA、Airpwn 等需要目标 STA 的能力，在未选择 STA 时阻止启动

### v0.6.28 (2026-12-09)
- Beacon Flood 新增 9 组场景预设：公共热点、咖啡/快餐、机场、商场、酒店、企业办公、中文 SSID、2.4G 压力、5G 压力
- 每个预设一次性填入 SSID 列表、信道、发送速率、随机 BSSID 和持续时间；默认自动应用“公共热点”，不再需要从空白开始手填
- 预设按钮高亮当前选择；手动修改任一参数后自动切回“手动参数模式”
- 预设标签带悬浮说明，显示信道、速率和 SSID 数量

### v0.6.27 (2026-12-09)
- 实验室参数和按钮增加悬停说明：目标 AP/STA、SSID、信道、持续时间、Beacon Flood 的 SSID 列表、发送速率、随机 BSSID、开始/返回按钮
- 信道悬停提示补充推荐值：2.4G 用 1/6/11，5G 用 36/40/44/48/149/153/157/161，52–144 为 DFS
- Beacon Flood 详情页隐藏目标 AP；该能力只使用信道和 SSID 列表，不再要求选择 AP
- 发送速率默认 20 帧/秒，并标注建议 20–30：本机 20 帧/秒目标实测约 16.9 fps，50 帧/秒反而约 15.6 fps
- 能力卡片增加悬停描述，参数名使用虚线提示，详情页提示“参数名悬停可查看说明和推荐取值”

### v0.6.26 (2026-12-09)
- 实验室改为能力卡片入口：每张卡片显示功能、目标要求和实现状态，点击进入独立参数/结果界面
- 新增 `Beacon Flood`：多 SSID 列表、随机 BSSID、10–1000 帧/秒、指定信道；实时显示唯一 BSSID/SSID、fps、失败数和结果评估
- `lab_inject.py` 新增 `--ssids`、`--rate`、`--random-bssid` 与逐帧随机 BSSID 构造
- 实验室结果区新增成功率/结论评估；扫描页与 PHY 卡片的 Radar 状态保留

### v0.6.25 (2026-12-09)
- 新增 `/api/radar/status`：解析 `iw phy` 的 radar detection 信道、`iw dev` 当前信道、`dmesg` 雷达日志
- 扫描页新增 `RADAR` 状态徽标，实验室 PHY 卡片新增雷达检测状态行；30 秒刷新一次
- 显示支持信道数、当前信道是否 DFS、最近雷达事件；无事件时明确显示“未发现”
- README 补充 Radar detection 状态口径与当前 Pi 实测状态

### v0.6.24 (2026-12-09)
- 新增实验室「PHY 带宽测试 · F05/F06」：依次切换 HT20、HT40、VHT20、VHT40、VHT80，读回实际 width/center 并发送固定帧数
- 结果表展示请求/实际带宽、中心频率、发送成功/失败、pps、raw Mbps；测试结束自动恢复原信道
- 新增 `phy_width_test.py` 与 `/api/phy/start`、`/api/phy/status`
- F05/F06 状态更新为“已支持（宽度实测 + 发射基线）”，并记录 CH36 实测数据
- README 新增「红队能力矩阵」：按侦察、无凭据注入、伪装、凭据面、硬件边界归类 F01–F20

### v0.6.23 (2026-12-09)
- 完善 F04：主动 Probe 不再跳过 DFS/radar 信道，DFS 52–144 在 regulatory 允许时纳入发射
- 实验室主动注入允许在 DFS 信道发送 Beacon/Probe Response/CSA 等帧；修正 5G 信道在 DS Parameter Set / CSA IE 中被截成 2.4G 信道号的问题
- 扫描结果对 52–144 信道显示 `5G DFS` 徽标；主动 Probe 结果新增 DFS 已纳入信道列表
- README 增加 F01–F20 能力编号与应用场景对照表

### v0.6.22 (2026-12-08)
- 实验室「目标 STA」从手填 MAC 改为下拉列表，自动读取当前选中 AP 的客户端 MAC、厂商和信号
- 选择目标 AP 或重新扫描后，客户端列表自动刷新；没有捕获到客户端时显示空状态
- 保留「广播（留空）」选项，Deauth/Disassoc 仍可广播
- 目标 STA 下拉与帧类型说明联动，切换 AP 时同步刷新

### v0.6.21 (2026-12-08)
- 实验室主动模式的帧类型下拉框增加逐项说明：选中 Probe/Deauth/Disassoc/Beacon/CSA/Quiet/TIM/RTS/CTS/ACK/BAR/BA/PS-Poll/DELBA/Airpwn/PrInS 时，下方实时显示该模式的功能、目标 STA 要求和预期效果
- 主动模式按钮文案随帧类型变化，例如「开始发送 Disassoc」
- 说明文案明确 PMF required、AID/SN/BA 上下文、SIFS 时序、开放网等生效边界

### v0.6.20 (2026-12-08)
- 实验室主动模式补齐 Probe Response 伪造、PS-Poll 伪造、CSA Action 三个帧类型
- 修正 Quiet IE 长度（6 字节）并保留 CSA Beacon / CSA Action 两种实现
- 主动帧类型列表覆盖 Probe Request/Response、Deauth、Disassoc、Beacon、CSA、Quiet、TIM、RTS、CTS、ACK、BAR、BA、PS-Poll、DELBA、Airpwn、PrInS（不可用）
- 实验室能力矩阵与帮助文案同步区分 Beacon、Action、控制帧和需要 STA/AID 上下文的方法

### v0.6.19 (2026-12-08)
- 实验室主动模式从单一 Probe 扩展为帧类型选择：Deauth、Disassoc、Beacon、CSA、Quiet、TIM、RTS、CTS、ACK、BAR、BA、DELBA
- 新增 `lab_inject.py`：Scapy 构造标准 802.11 管理/控制/数据帧，逐帧统计 raw socket 写入成功与失败
- 主动模式增加「目标 STA MAC」输入；Deauth/Disassoc 留空广播时前端二次确认
- Airpwn 增加明文 HTTP 响应数据帧构造，仅对开放网有效；PrInS 明确返回硬件不支持
- 发送记录表按 `信道 / 帧 / 目标 / 写入成功 / 失败` 展示；Probe 仍回收 Probe Response，其余帧不伪造响应结果
- 主动模式 UI 帮助文案、阶段名和失败信息同步更新

### v0.6.18 (2026-12-08)
- 实验室拆成「被动观测」/「主动 Probe」双模式；运行中显示阶段、进度、已抓帧数或已发送帧数
- 被动模式每秒刷新帧类型计数和 Deauth / Disassoc / Action 事件，不再等 30 秒结束才出结果
- 主动模式在目标单信道发送 Probe Request，实时回显 `信道 / 帧 / 目标 / 写入成功 / 失败`
- 主动结果增加 Probe Response 表（BSSID / SSID / 信道 / RSSI），并标明写入成功不等于空口送达
- `active_probe.py` 新增 `--channel`、`--bssid`、`--progress-file`，支持定向单信道探测和运行中进度文件
- 修正实验室控制帧 subtype 映射，`BAR/BA/PS-Poll/RTS/CTS/ACK/CF-End` 计数不再错位

### v0.6.17 (2026-12-08)
- 新增一级标签「实验室」：指定 AP 信道做被动帧统计，不发送任何注入帧
- 实验室统计 Beacon / Probe Response / Deauth / Disassoc / Action / RTS / CTS / ACK / BAR / BA / PS-Poll，并列出 Deauth / Disassoc / Action 事件
- 新增无凭据能力矩阵：按目标 AP 的 PMF 状态显示 Deauth/Disassoc、CSA/Quiet、Beacon 伪造等能力边界
- 扫描页新增 802.11 协议列和 PMF 列：从 pcap 的 ERP / HT / VHT / RSN 字段解析
- 扫描页主动 Probe 增加开关：打开即执行一次，完成后自动关闭
- 协议和 PMF 同步写入 WiFi 资源库，并在资产页按抓包文件名里的 BSSID 显示

### v0.6.16 (2026-12-08)
- 新增主动 Probe：`POST /api/probe/start` 启动后台任务，`GET /api/probe/status` 轮询结果；扫描页可填目标 SSID 或留空做广播探测
- 新增 `active_probe.py`：以 raw socket 逐信道发送标准 802.11 Probe Request，解析 Probe Response 的 BSSID / SSID / 信道 / RSSI，不依赖 scapy 或 mdk4
- 主动 Probe 会跳过 `disabled`、`no IR`、DFS/radar 信道，并在结果中列出跳过原因；扫描页显示实际发射信道、帧数、响应数和耗时
- 单射频互斥：扫描或攻击进行中不允许启动主动 Probe，避免 monitor 抢信道
- 修正 CN 判定：`country 98` 不再被按信道表猜成 CN；当前 AP 的 Country IE 为 US 时，CN 切换会返回失败并保留 US，需断开 wlan0 或使用 Country IE=CN 的 AP

### v0.6.15 (2026-12-08)
- 应用启动时固定 `TZ=Asia/Shanghai` 并调用 `time.tzset()`，页面时间、扫描记录、哈希结果时间统一按东八区显示，不依赖 Pi 的系统时区
- 新增 `GET /api/time`，返回当前东八区时间、时区名和 UTC 偏移，便于部署后直接核对
- 部署到 Pi 时仍会执行 `sudo timedatectl set-timezone Asia/Shanghai`，同时修正系统时区

### v0.6.14 (2026-12-08)
- 扫描页增加 `REG US / REG CN` 切换按钮，点击在 US 与 CN 之间切换 global regulatory
- 扫描页读取 `/api/regdomain`，按钮 title 显示当前国家、2.4G 与 5G 实际信道范围
- 扫描开始前按当前 regulatory 动态生成频段文案：US 为 `CH 1-11` / `CH 36-48 / 52-64 DFS / 100-144 DFS / 149-165`；CN 为 `CH 1-13` / `CH 36-48 / 52-64 DFS / 149-165`
- `/api/scan/status` 返回 `regdomain`；扫描中禁用切换，停止后恢复
- 扫描开始前再次 `iw reg set` 钉住当前国家，避免 AP Country IE 在重连后把 regulatory 改回去

### v0.6.13 (2026-12-08)
- 扫描页增加当前频段徽标：2.4G 段显示 `SCAN 2.4G`，5G 段显示 `SCAN 5G`，结束/停止/历史加载分别显示 `SCAN DONE` / `SCAN STOPPING` / `SCAN HISTORY`
- 2.4G 扫描明确使用 airodump `bg` 频段表（CH 1–14），软件层不剔除 12–14；12–14 能否实际收到取决于网卡 regulatory
- 扫描状态新增 `band`、`band_label`、`band_channels`、`band_duration`、`band_step`，页面可看到当前段和本段时长

### v0.6.12 (2026-12-08)
- 扫描页 AP 列表增加筛选标签：全部、有客户端、强信号、开放、WPS、2.4G、5G、隐藏 SSID、>60s 未刷新，标签上带数量
- AP 列表增加“最近发现”列，显示相对时间和绝对时间；超过 60 秒未刷新的 AP 可单独筛出，便于区分反复出现和已经消失的热点
- 信号列改为显示当前采样 dBm，并保留本次扫描峰值；排序按当前信号，不再被历史峰值误导
- 扫描状态返回 `refresh_interval`，页面显示后端采样周期（默认 2 秒，页面 1 秒刷新）
- AP 列表增加“信号刷新与寻源方法”说明：身体遮挡、360° 转向、多点交叉，避免单次反射峰值误判

### v0.6.11 (2026-12-08)
- 总览 Venn 的热点肚子由椭圆改为圆角矩形卡片，减少横向/纵向空白
- 肚子增加半透明渐变、内侧高光、柔和投影和 RSSI 描边，接近 liquid glass 效果
- 连线端点改为与矩形边界求交，不再按椭圆半径计算；点击肚子仍打开热点详情

### v0.6.10 (2026-12-08)
- 扩展客户端厂商识别：美的/格力/海尔等家电厂商、Raspberry Pi、NAS、音响、游戏主机
- 修复 `GD Midea Air-Conditioning Equipment`、`Raspberry Pi Trading` 等厂商明明可读却显示“未知”的问题
- 旧设备档案在读取时按新规则重新推断，无需重新扫描

### v0.6.9 (2026-12-08)
- 全局英文与数字统一为 JetBrains Mono；字体随服务本地加载，不依赖系统安装或外网
- 内置 Regular / Medium / Bold 三档字重，Mac、Windows 与手机显示一致
- 中文继续回退到系统无衬线字体，不做整页等宽化
- 关闭代码字体连字，BSSID、MAC、哈希和扫描编号不会出现 `::`、`->` 等串字
- 所有内联 `monospace` 和 SVG 标注统一到同一套 `--font-code` / `--font-ui` 字体栈

### v0.6.8 (2026-12-08)
- 热点/AP 新增本地角色识别：运营商光猫/家庭网关、小米路由器/AP、IoT 设备热点、DIRECT 直连热点、隐藏热点等，均带置信度与判断依据
- 热点详情、资源库卡片、热点为中心拓扑同步显示 AP 类型与厂商；同一 SSID 的不同 BSSID 区分 2.4G/5G、客户端数和“最新”标记
- 客户端类型改为按 MAC 回查设备档案，修复 Venn 详情与客户端表显示“未知”的问题
- 人工标记优先：`device_type_source=manual` 的 AP 不被本地规则覆盖

### v0.6.7 (2026-12-08)
- 总览Venn：只有热点/AP 是肚子；未归属客户端改为底部竖向平铺，不再放进灰色肚子；Probe 目标线直线避让
- 总览Venn：点击热点肚子打开热点详情（热点为中心 Venn + 当前客户端），点击设备打开设备档案
- 扫描：每次扫描生成唯一 scan_id；持续扫描期间每 15 秒原子覆盖写 live 快照
- 扫描：停止时写最终文件并删除 live 快照；中断后 live 文件会以“中断·可加载”出现在历史
- 扫描：历史显示开始/结束时间、scan_id、状态；详情展开时轮询不再重建表格导致跳走

### v0.6.6 (2026-12-08)
- 资源库新增独立“总览Venn”视图：按热点名分肚子，全部设备只出现一次
- 当前关联设备放进对应热点肚子；历史关联用蓝色虚线、Probe 用黄色点线连到目标热点
- 未被任何热点记录的 Probe SSID 进入“Probe 目标（未发现 AP）”区域
- D 仅监测设备集中在最外层灰区，不归属单个热点

### v0.6.5 (2026-12-08)
- 资源库“热点为中心”拓扑改为 Venn 关系图：A 当前关联、B 曾关联、C 探测过该 SSID
- 明确 A ⊆ B；C 与 A、B 可重叠；D 仅表示 monitor 看到设备但无关联/Probe 证据，不归属单个 AP
- 每个热点显示 A、B−A、C−B、A∩C、B−A∩C 计数，不再把三类关系当成互斥分类

### v0.6.4 (2026-12-08)
- 新增本地设备类型推断：厂商 + Probe SSID + 随机 MAC + 流量行为
- 设备档案表和详情弹窗显示类型标签、置信度与推断依据
- 设备档案读取失败时给出明确提示和重试按钮

### v0.6.3 (2026-12-07)
- 扫描结果保留未关联 / 探测中的设备，不再过滤 `(not associated)`
- 新增设备档案：当前关联状态、Probe 历史、关联状态变化、探测事件
- 扫描页新增“未关联 / 探测中的设备”列表；资源库新增设备档案与“只看未关联”筛选
- 客户端详情明确区分“已关联 AP”和“Probe 过的 SSID”；设备拓扑支持未关联节点
- 设备详情弹窗支持查看完整 Probe 历史与状态轨迹

### v0.2.2 (2026-12-04)
- 新增 PocketTerm35 掌机适配：640×480 响应式布局、触屏交互、kiosk 启动脚本
- 小屏下导航单行、表格可横滑、按钮触控目标 ≥36px
- 补充 PocketTerm35 系统侧配置（I2C 触控 overlay + USB HID 键盘）

### v0.2.1 (2026-09-22)
- 统一产品名 AirWave，新增 About 页面
- 字典按长度+字符集预切分，快速定位
- Hashcat 实时进度显示
- 修复历史扫描加载不显示数据的问题
- 全页面英文字体统一为 Cascadia Code

### v0.2.0 (2026-09-21)
- 攻击页面集成完整 Hashcat 参数
- 资产归档与从资产直接发起攻击
- 扫描页面显示客户端 MAC 列表
- 历史扫描记录保存与加载
- WPS 状态检测与加密类型识别
- 户外 AP 热点直连模式

### v0.1.0 (2026-09-20)
- 首次发布
- 基础 WiFi 扫描与 deauth 抓包
- SSH 上传到 Windows Hashcat 破解

## 相关项目

- [PiSubGhz](https://github.com/proapgandistic/PiSubGhz) - 树莓派 Sub-GHz 工具

## 免责声明

本项目仅供学习和授权测试使用。未经授权破解他人 WiFi 网络属于违法行为。请仅在自己拥有或已获得书面授权的网络上进行测试。

作者不对任何滥用本工具造成的损失承担责任。

## 许可证

GPL v3



# AirWave 红队能力对照表

版本：v0.7.2（2026-12-20）
硬件：树莓派 Kali + MediaTek MT7612U（`wlan1mon`，monitor/injection）
说明：本表只列红队主动能力；“已实测”指本轮或 v0.6.4x 有命令/API/抓包证据，“已实现待实测”指代码路径与 UI 已接通但尚未做端到端验收。

| 编号 | 能力 | 空口动作 | 前提条件 | 实现状态 | 实测证据 / 结果 | 主要边界 |
|---|---|---|---|---|---|---|
| F00 | 被动观测 | 只收不发，统计 Beacon / Probe Response / Deauth / Disassoc / Action / 控制帧 | 无 AP/STA 要求，需 monitor | 已实现，已实测 | 可在目标信道抓到真实 AP 与伪造帧；CH7 抓到 `小池塘2.0` 与 `CMCC-X5y7` | 单射频只能守一个信道；不跳频 |
| F01 | Beacon Flood | 大量随机 BSSID + 多 SSID 广播伪造 Beacon | 无 AP/STA 要求；需信道与 SSID 列表 | 已实现，已实测 | 80 SSID、CH7、1000 请求 pps，实测约 **661.8 Beacon/s**，8 秒内 **5,176 个唯一 BSSID**；客户端可见 | 单射频占空比有限；500 条全部同屏受客户端缓存限制 |
| F02 | 同信道压制评估 | 基线抓包 → 占空比引擎压制 → 恢复抓包，比较目标 AP Beacon 速率；引擎支持长帧 1Mbps / CTS-NAV / RTS-NAV / mdk4 Beacon | 需目标信道；目标 BSSID 可选（手填/扫描选择）；SSID 列表 | 已实现，已实测 | CH7、`小池塘2.0`（`9C:9D:7E:7D:70:E3`）：长帧 250B 不节流，`pcap_inject` 实测 **502.9fps**、理论占空 **100%**；基线目标 **7.8/s**，压制中 **9.6/s**，恢复 **6.8/s**，丢失率 **0%**；CTS/RTS NAV 覆盖 100% 时同样 0% 丢失 | 只证明 AP Beacon 存活；客户端 Ping/吞吐需第二台同信道 STA；单网卡包级注入无法形成连续载波 |
| F03 | Beacon 伪造（evil twin） | 伪造指定 AP 的 Beacon / SSID / BSSID | 需 AP（或手填 BSSID/SSID），需信道 | 已实现，待端到端实测 | 代码路径与卡片已接通；本轮未单独验收客户端是否接受 | 前关联帧不需要密钥，但客户端可能校验 BSSID/SSID |
| F04 | Probe Request | 主动发 Probe Request，回收 Probe Response | 无 AP/STA 要求；SSID 可选；需信道 | 已实现，已实测 | 15 秒发 32 帧、收到 2 个响应：`小池塘2.0`、`CMCC-X5y7` | 单信道、短时窗；广播 Probe 可能被 AP 忽略 |
| F05 | Probe Response 伪造 | 伪造目标 AP 的 Probe Response 回应客户端 | 需 AP；STA 可选；需信道 | 已实现，待端到端实测 | 解析已修正（跳过 12 字节固定字段后取 IE）；本轮未做客户端接受度验收 | 客户端可能校验 BSSID/SSID/时间戳 |
| F06 | Deauth | 以目标 AP BSSID 向 STA 发 Deauth | 需 AP；STA 可选（留空广播） | 已实现，待端到端实测 | 卡片/接口已接通；本轮未单独验收断连率 | PMF 强制后失效；广播会影响该 AP 下所有客户端 |
| F07 | Disassoc | 以目标 AP BSSID 向 STA 发 Disassoc | 需 AP；STA 可选 | 已实现，待端到端实测 | 同上 | PMF 强制后失效 |
| F08 | CSA Beacon | 伪造带 CSA IE 的 Beacon，诱导客户端换信道 | 需 AP；无 STA 要求 | 已实现，待端到端实测 | 卡片/接口已接通 | 客户端是否跟随取决于实现与 CSA 参数 |
| F09 | CSA Action | 发 Spectrum Management CSA Action | 需 AP + STA | 已实现，待端到端实测 | 卡片/接口已接通 | PMF 强制后受保护 |
| F10 | Quiet | 伪造带 Quiet IE 的 Beacon | 需 AP；无 STA 要求 | 已实现，待端到端实测 | 卡片/接口已接通 | 依赖客户端解析 Quiet IE |
| F11 | TIM | 伪造 TIM IE Beacon | 需 AP；无 STA 要求 | 已实现，待端到端实测 | 卡片/接口已接通 | 依赖客户端休眠/缓存解析 |
| F12 | RTS | 发 RTS 占用/干扰 | AP/STA 可选；需 SIFS 时序 | 已实现，待端到端实测 | 卡片/接口已接通 | 单帧 NAV 有限；需精确时序 |
| F13 | CTS | 发 CTS 设置 NAV | AP/STA 可选；需 SIFS 时序 | 已实现，待端到端实测 | 卡片/接口已接通 | 单帧最长 32767 µs |
| F14 | ACK | 伪造 ACK（covert jamming） | AP/STA 可选；需 SIFS 时序 | 已实现，待端到端实测 | 卡片/接口已接通 | 需抢在 SIFS 内，成功率依赖硬件 |
| F15 | BAR | 伪造 Block Ack Request | 需 AP + STA；需 BA 上下文 | 已实现，待端到端实测 | 卡片/接口已接通 | 需有效 SN/上下文 |
| F16 | BA | 伪造 Block Ack | 需 AP + STA；需 BA 上下文 | 已实现，待端到端实测 | 卡片/接口已接通 | 需有效 BA 会话 |
| F17 | PS-Poll | 伪造 PS-Poll | 需 AP + STA；需 AID/关联 | 已实现，待端到端实测 | 卡片/接口已接通 | AP 可能忽略无效 AID |
| F18 | DELBA | 伪造 DELBA 拆 BA | 需 AP + STA；需 BA 会话 | 已实现，待端到端实测 | 卡片/接口已接通 | 依赖厂商/BA 上下文 |
| F19 | Airpwn | 嗅探 HTTP 请求并抢发伪造响应 | 需 AP + STA；通常仅开放网 | 已实现，待端到端实测 | 卡片/接口已接通 | 需先嗅探请求并抢在服务器前发出 |
| F20 | PrInS | PHY preamble 注入 | 需 SDR | 硬件不支持 | MT7612U 不支持，UI 已标注 | 需要 SDR 平台 |

## 本轮新增结论

- 同信道评估的自动流程已经跑通：基线 5 秒、压制 N 秒、恢复 4 秒，结果包含基线/压制/恢复三段 Beacon 速率、目标 AP 丢失率、唯一 BSSID 数、占空估算和判定。
- 占空比引擎已从“堆 Beacon”扩展为四种：长帧 1Mbps（`data`，默认）、CTS-to-self NAV、RTS-NAV、mdk4 Beacon 对比。长帧用 `pcap_inject` 突破 scapy raw socket 的 ~270pps 上限，250B 不节流发送实测约 **502.9fps**、理论占空 **100%**。
- CH7 实测：长帧理论占空 100% 下，目标 AP 仍保持 **9.6/s** Beacon，`wlan0` ping 网关 20/20、0% 丢失；CTS/RTS 的 NAV 覆盖率 100% 时同样没有压低目标 Beacon。结论：该 AP 的 Beacon 不受 NAV 约束，且单网卡因收发半双工和驱动队列，无法形成无间隙连续载波；要真正占满信道需要连续波/SDR 或第二块网卡分时互补。
- CH6 当前未发现真实 AP；如需验证 CH6，请在“评估目标 BSSID”手填该信道 AP 的 BSSID，或先用扫描页确认 CH6 目标。

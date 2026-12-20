# AirWave OwnTracks MQTT/WSS 通道

## 最终公网口径

iPhone 不直接连接未映射的 `8883`，而是复用已经映射的 FTW TLS 边缘：

```text
wss://ftp.hexagonfilm.cn:28080/mqtt
```

调用链：

```text
iPhone OwnTracks
  -- WSS /mqtt --> FTW :28080 tls_edge_proxy.py
  -- 原始 WebSocket 转发 --> 127.0.0.1:8083 Mosquitto WebSocket
  -- MQTT publish --> Mosquitto
  -- 127.0.0.1:1883 --> mqtt_bridge.py
  -- HTTP Basic Auth --> 127.0.0.1:8010/api/location
```

OwnTracks iOS 当前版本的 WebSocket 路径固定为 `/mqtt`，子协议为 `mqtt`，没有单独的 path 配置项。

iOS 只有在 `subTopic` 为空、使用内置默认订阅时才自动追加 `.../cmd`；一旦显式配置 `subTopic`，必须在字符串末尾自行加入 `owntracks/%u/%d/cmd`，否则设备能上报但不会接收远程命令。配置文件还必须显式设置 `usePassword=true`；iOS 仅在该开关启用时把 MQTT 密码放入 CONNECT。

## 本机服务

- Mosquitto 2.1.4：
  - `127.0.0.1:1883`：本机 MQTT，仅供桥和诊断；
  - `127.0.0.1:8083`：本机 MQTT-over-WebSocket；
  - `0.0.0.0:8883`：可选原生 MQTTS，当前公网未映射。
- `center/mqtt_bridge.py`：订阅 `owntracks/#` 并转发到中心 `/api/location`。
- `center/tls_edge_proxy.py`：
  - 原有 HTTPS 白名单接口继续在 `28080`；
  - 仅当 `GET /mqtt` 且包含 WebSocket Upgrade 时，原始转发到 `127.0.0.1:8083`。
- 开机启动：当前用户 Startup 中的 `AirWaveMQTT.vbs`、`AirWaveMQTTBridge.vbs`。TLS 边缘继续使用原有 `AirWaveCenterTLSEdge` 启动链路。

## 已验证

- `127.0.0.1:8883` TLS + 手机账号密码认证成功。
- `127.0.0.1:28080/mqtt` WSS + MQTT CONNECT + QoS 1 publish 成功。
- WSS 测试 `status` 已进入 `center_data/owntracks_last_protocol.json`。
- 云主机经公网访问 `https://ftp.hexagonfilm.cn:28080/mqtt` 得到：

```text
HTTP/1.1 101 Switching Protocols
```

- TLS 边缘原有健康检查 `GET /api/health` 返回 HTTP 200。

## iPhone 导入

导入：

```text
configs/owntracks-mqtt-ftw.otrc
```

关键字段：

| 字段 | 值 |
|---|---|
| Mode | MQTT（`mode=0`） |
| Host | `ftp.hexagonfilm.cn` |
| Port | `28080` |
| TLS | 开 |
| WebSockets (`ws`) | 开 |
| WebSocket Path | 固定 `/mqtt`，无需填写 |
| Auth | 开 |
| Username | `user` |
| Password | 见 `.otrc` 或 `center/center_data/mqtt/mqtt.json` |
| Device ID | `E82132F0-6EAE-4FA5-AC83-D551443E9896` |
| Tracker ID | `96` |
| Publish Topic Base | `owntracks/%u/%d` |
| Subscribe Topic | `owntracks/+/+ owntracks/+/+/event owntracks/+/+/info owntracks/%u/%d/cmd` |
| Publish/Subscribe QoS | `1` |
| Keep Alive | `300` 秒 |
| Clean Session | 关 |
| `cmd` | 开 |
| `allowRemoteLocation` | 开 |
| `remoteConfiguration` | 开 |

## 命令发布

命令 Topic：

```text
owntracks/user/E82132F0-6EAE-4FA5-AC83-D551443E9896/cmd
```

示例：

```powershell
py "C:\Users\7950x\Desktop\software i like\AirWave\mqtt\publish_cmd.py" --action reportLocation
py "C:\Users\7950x\Desktop\software i like\AirWave\mqtt\publish_cmd.py" --action status

py "C:\Users\7950x\Desktop\software i like\AirWave\mqtt\publish_cmd.py" `
  --action setConfiguration `
  --set locatorInterval=15 `
  --set locatorDisplacement=20
```

公网 WSS 自检：

```powershell
py "C:\Users\7950x\Desktop\software i like\AirWave\mqtt\test_wss.py"
```

## 可选原生 8883

如果以后要让 App 使用原生 MQTTS 而不是 WSS，再补：

1. 路由器 TCP `8883 -> 192.168.31.139:8883`；
2. Windows 防火墙放行 `mosquitto.exe` 或 TCP `8883`。

当前 WSS 方案不依赖这两项，因为 `28080` 已映射且 TLS 边缘已有入站放行。

## 旧 HTTP 队列

切换协议不保证迁移 HTTP 本地待发队列。MQTT/WSS 只承载切换后的新消息和远程命令；若必须保留旧串行补传点，应先让 HTTP 队列排空。

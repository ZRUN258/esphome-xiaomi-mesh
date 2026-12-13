# ESPHome Xiaomi BLE Mesh Add-on

通过家中已有的 **标准 ESPHome Bluetooth Proxy (ESP32)**（无需刷 `xiaomi_mesh_adv`）或宿主机/USB 蓝牙，直接接入并控制 **领普 / 小米蓝牙 Mesh 1.0 & 2.0**、**标准 SIG Mesh (`0x1827` PB-GATT)** 与 **MiBeacon (`0xFE95`) / 多品牌蓝牙**设备，无需专有小米多模网关。

## 快速使用（小白 MAC + 按键识别流程）

1. 启动本加载项（默认已开启 `host_dbus: true` 与 `local_ble: true`，会自动扫描盒子自带或 USB 蓝牙适配器；若仅用 ESP32 代理，可在加载项配置或 Web UI 中关闭 `local_ble`），点击 **打开 Web UI**（默认端口 `18090`）。
2. 在 **ESPHome 蓝牙代理** 中可直接启用本机蓝牙，或点击 **mDNS 扫描** / 手动填入标准 ESP32 蓝牙代理（或已刷固件的 [大金 BRY88AB151K](https://github.com/elvin-li/esphome-daikin-bry88ab151k)）的 IP 与 Noise 加密密钥。
3. **在「接入向导 / Mesh 网络密钥」标签页按设备类型选择**：
   - **领普 / 米家原厂 Mesh 与普通蓝牙设备（推荐）**：先用手机蓝牙在米家 App 配网一次设备，再点击 **「米家扫码提取（免网关）」**（使用家庭创建者账号）或导入 XiaomiHub / Gateway 3 导出 JSON（切勿对原厂设备点击「生成本地离线密钥」）。
   - **纯本地离线标准 SIG Mesh 设备 (`0x1827`)**：在高级离线建网折叠区生成本地离线密钥，再点击 **一键离线配网**。
4. **添加设备（不用懂单播地址）**：
   - 点击 **「全屋按键对码 / 按键识别添加」**，把开关的各路按键各按一遍，系统自动识别 **MAC 地址、路数（1/2/3 键）与多代理信号强度 (RSSI)**，起名批量保存即可；也可标注每个代理所在房间实现自动分房。
5. **ESP 发射组件与故障自愈**：
   - 如全屋无 `0x1828` 常电节点（如仅单火开关），在 **「ESP 发射组件与代理部署」** 生成 `xiaomi_mesh_adv` YAML 或下载 `xiaomi_mesh_adv.zip` 刷入 1 台 ESP32，并点 **「⚡ 发射自检」**（注意 `xiaomi_mesh_adv` **禁止**与 `esp32_ble_server` / `esp32_ble_beacon` / `esp32_improv` 同 YAML 混用）；
   - 若密钥源自仍在运行的小米网关（占用 `0x0001`），请在 Web UI 切换 `0x7E88` 等高位独立控制地址防重放；
   - 保持开启「开关误重置自动自愈」，意外恢复出厂后可原地自动回绑并恢复凌动开关与上电状态。
6. **人在传感器 / 体重秤 / 多品牌蓝牙批量接入**：
   - **BLE Mesh 版**（如领普 ES1 插电版）触发后直接批量勾选保存；
   - **MiBeacon / 被动 BLE**（领普 ES3、温湿度计、门磁、小米体重秤/体脂秤、青萍、ATC、BTHome、SwitchBot）可直接一键批量接入明文设备，加密设备填入 32 位 `BeaconKey / Bindkey`（扫码可自动拉取）。
7. 在 **Home Assistant MQTT 自动发现** 中填入 Mosquitto Broker 地址，设备秒级出现在 Home Assistant 中。

## 常见问题速查

| 现象 | 排查方向 |
| --- | --- |
| 能看状态但点击控制没反应 | ① 无 `0x1828` 节点需部署 `xiaomi_mesh_adv` `0x2A` 发射器（或 Linux Raw HCI `:6053` 代理）；② 与在用小米网关同占 `0x0001` 需切换 `0x7E88` 防重放地址；③ 核对 `NetworkID` 是否匹配当前家庭 |
| 两次扫码 `NetworkID` 不同 | 核对多家庭是否选对目标家庭、是否使用家庭创建者账号、是否误点「生成本地离线密钥」 |
| 「当前 GATT 代理」/ 状态徽章显示 `0x2A 广播直发就绪`（HACS 为 `adv_0x2a_ready`） | 正常状态，表示当前正走 `0x2A` 广播直发通道，无需连接 `0x1828` GATT |
| `local_ble` 宿主机蓝牙不可用 | 在加载项配置或 Web UI 关闭 `local_ble`，改用 ESP32 `bluetooth_proxy` 接入即可 |

完整教程与 12+ 排错问答见仓库文档：[安装手册](https://github.com/elvin-li/esphome-xiaomi-mesh/blob/main/docs/INSTALL.md) · [实战教程](https://github.com/elvin-li/esphome-xiaomi-mesh/blob/main/docs/TUTORIAL.md) · [FAQ](https://github.com/elvin-li/esphome-xiaomi-mesh/blob/main/docs/FAQ.md)。

# ESPHome Xiaomi BLE Mesh

> **用普通的 ESPHome 蓝牙代理（ESP32）直接搞定小米蓝牙 Mesh 1.0 / 2.0 与 MiBeacon（`0xFE95`），像 BTHome 一样原生、本地、零专有网关接入 Home Assistant！**

[![Tests](https://github.com/elvin-li/esphome-xiaomi-mesh/actions/workflows/tests.yml/badge.svg)](https://github.com/elvin-li/esphome-xiaomi-mesh/actions/workflows/tests.yml)
[![Docker](https://github.com/elvin-li/esphome-xiaomi-mesh/actions/workflows/docker-publish.yml/badge.svg)](https://github.com/elvin-li/esphome-xiaomi-mesh/actions/workflows/docker-publish.yml)
[![Home Assistant](https://img.shields.io/badge/Home%20Assistant-2026.9.0%2B-41BDF5?logo=home-assistant)](https://www.home-assistant.io/)
[![License: Source-Available NC-ND](https://img.shields.io/badge/License-Source--Available%20NC--ND-orange.svg)](LICENSE)

> [!IMPORTANT]
> **许可声明 / License**：本项目为 **源码公开・仅限个人非商用原样自用**（Source-Available, Personal Non-Commercial, No-Derivatives），非开源软件。未经 `elvin-li` 书面许可，禁止复制代码、私自修改衍生、再分发及任何商业用途。详见 [LICENSE](LICENSE)。

[简体中文](#目录) · [English Summary](#english-summary) · [安装手册](docs/INSTALL.md) · [实战教程](docs/TUTORIAL.md) · [常见问题 FAQ](docs/FAQ.md) · [HAOS 加载项文档](addon/DOCS.md)

---

## 目录

- [关联项目与生态选型](#关联项目与生态选型)
- [核心特性](#核心特性)
- [架构总览](#架构总览)
- [四种部署方式（任选其一）](#四种部署方式任选其一)
- [ESPHome 配置示例](#esphome-配置示例)
- [关于密钥与两种接入模式](#关于密钥与两种接入模式)
- [高频问答精选（FAQ）](#高频问答精选faq)
- [本地开发与测试](#本地开发与测试)
- [English Summary](#english-summary)
- [License / 许可协议](#license--许可协议)

---

## 关联项目与生态选型

| 项目 | 定位与职责 | 选型与协同说明 |
| --- | --- | --- |
| **[UniHome](https://github.com/elvin-li/unihome)** | 全屋多生态本地统一 HA 集成（15+ 品牌直连 / WebRTC / BLE Mesh / 能源 / AI） | 如果需要全屋统一接入 Wi-Fi 设备、大家电、视频与小爱，**装 UniHome 即可**（已内置同源 BLE Mesh 代理池，勿重复装本集成） |
| **[ESPHome Xiaomi Mesh](https://github.com/elvin-li/esphome-xiaomi-mesh)**（当前项目） | 专注小米 BLE Mesh 1.0/2.0、MiBeacon 与多品牌被动蓝牙接入 | **只想轻量接入蓝牙/Mesh 设备**，或独立运行 Docker / HAOS Add-on / Linux `:6053` 纯代理时选用本仓库 |
| **[XiaomiHub](https://github.com/elvin-li/xiaomihub)** | 小米中枢备网关、容灾接管与极客版服务 | 需要为小米中枢路由器做主备容灾或极客版自动免密时选用，亦可直接复用标准 ESP32 代理 |
| **[ESPHome Daikin BRY88AB151K](https://github.com/elvin-li/esphome-daikin-bry88ab151k)** | 大金空气质量检测仪免拆机无线直刷 ESPHome 预编译固件 | 内置标准蓝牙代理与本仓库 `xiaomi_mesh_adv` `0x2A` 发射器，几十元即可兼作房间温湿 CO₂ 站与 Mesh 发射节点 |
| **[ZhongHong Local VRF](https://github.com/elvin-li/zhonghong-local)** | 中弘中央空调 VRF `<1 ms` 零依赖 HA 集成 | 专项接入中弘网口中央空调网关 |
| **[BE6500 Panel](https://github.com/elvin-li/be6500-panel)** | 小米 BE6500 / BE6500Pro OpenWrt `:7777` 面板 | 在路由器端全网页管理 ShellCrash 并做小米中枢 `runc` 拆包省内存 |

---

## 核心特性

1. **零固件魔改，直接复用标准 ESPHome `bluetooth_proxy`（与 BTHome 完美共存）**
   - 家里已有的 ESP32 / C3 / S3 / C6 代理无需刷专有固件即可被动接收并本地解密广播、建立 `0x1828` GATT Proxy 长连接；
   - 面对无 `0x1828` 常电节点（如全屋单火开关）的家庭，内置可选 **`xiaomi_mesh_adv`（`0x2A` ADV-Bearer）** 外部组件（支持 Web UI / HACS 一键生成 YAML、下载离线组件包与 `⚡ 发射自检`）。
2. **双通道协议栈 + 多节点集群协同（`v0.12.4–v0.12.11`）**
   - **集群主备选举与防分叉负载均衡**：多代理自动选举 **主节点 / 备协同**（`+12.0 / 60s` 迟滞防抖、单节点 `4 台` 软上限、无特定目标组控 `[主节点, 备协同]` `25 ms` 错峰协发）；
   - **GATT Proxy (`0x1828`) + 被动 `0x2A` 自动纠偏**：自动匹配 `NetworkID = k3(NetKey)`、支持 SAR 分段选择重传、异网/密钥诊断、`IV Index` 双密钥自动纠偏与 `256` 步 `SEQ` 块预留减损；
   - **MIoT (`0x038F`) + SIG (`0x8202`) 自动学习 + 组控多播 (`0xC000–0xFEFF`)**：控灯/开关下发后自动 ACK 校验重发，提供 `esphome_xiaomi_mesh.send_group_command` 服务避开多灯 ACK 风暴，支持高位独立控制地址（如 `0x7E88`）消除与在用网关 `0x0001` 的重放冲突。
3. **开关误重置自动自愈 + 凌动 / 上电状态无感恢复（`v0.12.3–v0.12.11`）**
   - 自动监测已保存开关发出的 `0xFE95` / `0x1827` / `0x2B` 恢复出厂广播，待自愈期间将实体安全置为 `unavailable` 防止误控；
   - `0x1827` 设备本地 PB-GATT 原地重配，`0xFE95` 设备择优调度局域网小米网关（UDP `:54321`）自动重绑定，**原地接管新单播地址（保留原 `did`、房间与 HA `entity_id`）**，并自动恢复复位前的 **凌动开关（Flex Mode）** 与 **通电默认状态**（支持跨重启持久化）。
4. **小白零门槛：免网关扫码提取 + 按键识别 + 就近自动分房**
   - **米家扫码一键提取**：纯内存一次性拉取家庭 `NetKey`/`AppKey`、房间列表、设备列表及 `BeaconKey`（用后即焚不留云端凭据）；
   - **按键识别添加开关/灯**：走过去把多键开关各按一遍，自动识别 MAC、路数与底层地址，起名保存即可；
   - **按信号就近分配房间**：根据各蓝牙代理实测 RSSI 与 KNN 指纹自动填入 HA `Area`（绝不覆盖手工设置）。
5. **完整 MIoT-Spec v2 物模型库 + 9 大 HA 原生实体平台**
   - 内置离线压缩索引覆盖 **4,498 款** BLE Mesh 型号与 **337 套**完整物模型（约 `58 KB`），全量 **16,518 款**型号按需动态缓存；
   - 原生生成 `light`（含 SIG Light HSL 彩光/色温/灯效）、`switch`（含插座与配置开关）、`cover`（窗帘/开窗器）、`climate`（温控器/空调/浴霸）、`event` & 原生 Device Triggers（单击/双击/长按）、`select`、`number`（含紫米 `zimi.plug.zncz01` Q16.16 功率保护缩放）、`sensor` 与 `binary_sensor`。
6. **多品牌被动蓝牙 + 标准 `0x1827` PB-GATT 离线配网**
   - 同时解密小米 `0xFE95` v2–v5 传感器（含 `v0.12.11` MIoT-Spec 门锁事件/异常/门状态/门铃、林浦 `HS1BB2`/`ES5B` 与扩展电量 EID + 分模型消歧）、小米体重秤/体脂秤（`0x181D`/`0x181B`/S400）、花花草草/水壶/牙刷/体温计、青萍 (`0xFDCD`)、ATC1441/PVVX (`0x181A`)、BTHome v1/v2 (`0x181C`/`0xFCD2` 明文与加密) 及 SwitchBot (`0xFD3D`/`0x0969`)，支持可选免密传感器自动入网；
   - 仅依赖 `cryptography`（HACS 含 `bleak-retry-connector`），兼容 Linux Raw HCI 16 字节过滤器、BLE 5.x 扩展广播、ESPHome `2026.11+` `StringRef` 与 `ExecuteServiceArgument` `sint32` 修复、小米扫码分片域名白名单/STS Cookie/长轮询瞬断加固、SEQ 确认写入屏障与 fail-closed 日志保护、代理任务代际令牌隔离及共享核心 `protocol_core.py`（`v0.12.11`）。

---

## 架构总览

```mermaid
flowchart LR
  subgraph Devices["小米 BLE / Mesh 设备"]
    M1["常电 Mesh 灯 / 开关 / 插座<br/>(0x1828 GATT Proxy + 中继)"]
    M2["单火开关 / Mesh 传感器<br/>(0x2A Mesh ADV)"]
    MB["温湿度 / 门磁 / 人体 / 按键 / 体重秤<br/>(0xFE95 / BTHome / 多品牌 BLE)"]
  end

  subgraph Proxies["普通 ESP32 (标准 ESPHome bluetooth_proxy)"]
    E1["客厅 ESP32<br/>active: true"]
    E2["卧室 ESP32 / 大金 BRY88AB151K<br/>active: true"]
    E3["可选: xiaomi_mesh_adv<br/>(无 0x1828 节点时直发 0x2A)"]
  end

  subgraph Core["esphome-xiaomi-mesh"]
    HACS["方式 A: HACS 原生集成<br/>(直接复用 HA Bluetooth 栈)"]
    BR["方式 B/C: Docker / HAOS Add-on<br/>(Web UI 2.0 :18090 + HA MQTT)"]
    PX["方式 D: Linux / N1 纯蓝牙代理 (:6053)<br/>(无状态透传 + Raw HCI 0x2A 收发)"]
  end

  M1 <-->|"GATT 0x1828"| E1
  M2 -->|"AD 0x2A"| E2
  M2 <-->|"可选 Raw HCI 0x2A"| PX
  MB -->|"0xFE95 / BLE"| E1
  MB -->|"0xFE95 / BLE"| E2
  E3 -.->|"可选 0x2A TX"| M2
  E1 <--> Core
  E2 <--> Core
  E3 <--> Core
  PX -.->|":6053"| HACS
  Core <--> HA["Home Assistant<br/>light / switch / cover / climate / select / number / event / sensor / binary_sensor"]
```

---

## 四种部署方式（任选其一）

> 完整参数表、环境变量与固件详情请看 **[详细安装手册 docs/INSTALL.md](docs/INSTALL.md)**。

### 方式 A：Home Assistant HACS 原生集成（最推荐，要求 Home Assistant `2026.9.0+`）

直接接入 Home Assistant 内置 `bluetooth` 栈，**零配置自动复用你在 HA 中已接入的所有 ESPHome Bluetooth Proxy 和本机蓝牙适配器**。

> [!WARNING]
> **请勿将同一台 ESP32 同时添加到 Home Assistant 内置 ESPHome 集成和本集成直连 `:6053` 代理池！** ESPHome 同一时间仅允许 1 个原始广播订阅者，重复添加会导致丢包并触发订阅冲突告警。在 HA 内使用时保持直连 `:6053` 列表为空即可。

1. 点击下方按钮一键添加 HACS 仓库（或手动在 HACS → **自定义存储库** 添加 `https://github.com/elvin-li/esphome-xiaomi-mesh`，类别选 **Integration**）：

   [![Open your Home Assistant instance and open a repository inside the Home Assistant Community Store.](https://my.home-assistant.io/badges/hacs_repository.svg)](https://my.home-assistant.io/redirect/hacs_repository/?owner=elvin-li&repository=esphome-xiaomi-mesh&category=integration)

2. 下载安装 **ESPHome Xiaomi BLE Mesh** 并重启 Home Assistant。
3. 点击一键添加集成（或 **设置 → 设备与服务 → 添加集成 → `ESPHome Xiaomi BLE Mesh`**），勾选「米家扫码一键提取」或导入 JSON：

   [![Open your Home Assistant instance and start setting up a new integration.](https://my.home-assistant.io/badges/config_flow_start.svg)](https://my.home-assistant.io/redirect/config_flow_start/?domain=esphome_xiaomi_mesh)

### 方式 B：Docker / Docker Compose（独立 Web UI `:18090` + HA MQTT）

```bash
git clone https://github.com/elvin-li/esphome-xiaomi-mesh.git && cd esphome-xiaomi-mesh
docker compose up -d                                # 轻量版 (:latest，搭配 ESP32 代理)
docker compose -f docker-compose.ble.yml up -d      # 蓝牙挂载版 (:ble，复用宿主机/USB 蓝牙)
```

浏览器访问 `http://<你的IP>:18090` 完成扫码/导密、代理发现与 HA MQTT 配置。

### 方式 C：Home Assistant OS 加载项（Add-on）

[![Open your Home Assistant instance and show the add add-on repository dialog with a specific repository URL pre-filled.](https://my.home-assistant.io/badges/supervisor_add_addon_repository.svg)](https://my.home-assistant.io/redirect/supervisor_add_addon_repository/?repository_url=https%3A%2F%2Fgithub.com%2Felvin-li%2Fesphome-xiaomi-mesh)

安装并启动 **ESPHome Xiaomi BLE Mesh**（默认开启 `host_dbus: true` 与 `local_ble: true`），点击 **打开 Web UI**（详见 [addon/DOCS.md](addon/DOCS.md)）。

### 方式 D：N1 / 树莓派 / Armbian Linux 纯蓝牙代理模式（`:6053`）

将闲置带蓝牙的 Linux 主机变为标准 ESPHome `:6053` 蓝牙代理（含 Linux Raw HCI `0x2A` 收发，无本地控制器与 SEQ 冲突）：

```bash
git clone https://github.com/elvin-li/esphome-xiaomi-mesh.git && cd esphome-xiaomi-mesh
docker compose -f docker-compose.proxy.yml up -d
```

---

## ESPHome 配置示例

- **标准蓝牙代理（95%+ 家庭适用）**：见 [`esphome/examples/stock_bluetooth_proxy.yaml`](esphome/examples/stock_bluetooth_proxy.yaml)（只需 `esp32_ble_tracker` `active: true` + `bluetooth_proxy` `active: true`）。
- **可选 `0x2A` ADV-Bearer 主动直发（无 `0x1828` 节点时使用）**：见 [`esphome/examples/adv_bearer_proxy.yaml`](esphome/examples/adv_bearer_proxy.yaml)，引入 `github://elvin-li/esphome-xiaomi-mesh@main` 的 `xiaomi_mesh_adv` 组件（**严禁**在同一 YAML 混用 `esp32_ble_server` / `esp32_ble_beacon` / `esp32_improv`）。

---

## 关于密钥与两种接入模式

> 完整操作图文步骤（含按键识别、单播顺延、组控多播、自愈配置、人在传感器与体重秤接入）请参阅 **[实战使用教程 docs/TUTORIAL.md](docs/TUTORIAL.md)**。

- **模式 1：小米原厂 Mesh 1.0/2.0 & 普通蓝牙设备（推荐）**：
  - 原厂设备首次入网需校验小米云证书，**切勿点「生成本地离线密钥」**；只需先用手机蓝牙在米家 App 配网一次（**不需要小米网关**），再用本工具「米家扫码提取（免网关）」即可一次性拉取 `NetKey`、`AppKey`、设备列表、房间与 `Bindkey`，**之后 100% 脱离小米网关与云端纯本地运行**。
  - 添加开关时使用 **「按键识别添加开关 / 灯」** 把各键按一遍即可自动对齐 MAC、路数与协议，无需理解单播地址（组控支持 `0xC000–0xFEFF`）。
- **模式 2：纯本地离线私有 SIG Mesh（`0x1827` PB-GATT）**：
  - 仅适用于开源固件/通用标准 SIG Mesh 设备，可点击「生成本地离线密钥」并通过代理执行 ECDH P-256 一键离线配网与 `DeviceKey` 自动绑定。

---

## 高频问答精选（FAQ）

> 更多问题与完整排查步骤请参阅 **[完整常见问题解答 docs/FAQ.md](docs/FAQ.md)**。

<details>
<summary><strong>1. 同一个手机扫码两次出来的 <code>NetworkID</code> 不一样，或者能看状态但控制报错？</strong></summary>

请检查是否点击过「生成本地离线密钥」覆盖了米家密钥，或扫码时选错家庭 / 使用了非「家庭创建者」账号（共享成员账号无完整 Mesh 密钥权限）。请使用创建者账号重新扫码并核对目标家庭。
</details>

<details>
<summary><strong>2. 为什么「当前 GATT 代理」显示 <code>disconnected</code> 或 <code>adv_0x2a_ready</code>？</strong></summary>

并非故障。对于不广播 `0x1828` 的单火开关 / 部分 Mesh 2.0 节点，或 GATT 槽位被现有小米网关占用时，只要有任意节点启用了 `xiaomi_mesh_adv`（或 Linux Raw HCI），系统会自动走零等待 `0x2A` 广播直发并显示 `adv_0x2a_ready`，控制照常秒级生效。
</details>

<details>
<summary><strong>3. 能收到开关按键状态更新，但点 HA 开关没反应怎么排查？</strong></summary>

按顺序核对三点：① 家里若无 `0x1828` 常电节点，需给至少 1 台 ESP32 刷入 `xiaomi_mesh_adv`（或部署带 Raw HCI 的 Linux/N1 `:6053` 蓝牙代理）才能发射控制帧；② 若同时保留了在用小米网关（占用 `0x0001`），请在 Web UI 切换高位控制地址（如 `0x7E88`）防止 SEQ 重放被丢弃；③ 检查是否与实体所在家庭的 `NetworkID` 一致。
</details>

<details>
<summary><strong>4. 小米体重秤、体脂秤、小爱音箱、Wi-Fi 设备能不能接入？</strong></summary>

支持小米体重秤 1/2 (`0x181D`)、体脂秤 1/2 (`0x181B`)、S400 (`0x6E16`) 及温湿度计/门磁/花花草草/水壶等蓝牙设备；不支持小爱音箱与纯 Wi-Fi 设备（需要接入全屋设备请使用 [UniHome](https://github.com/elvin-li/unihome)）。
</details>

<details>
<summary><strong>5. 领普/米家原厂开关能点「生成本地离线密钥」直接免米家配网吗？</strong></summary>

不能。原厂固件首次入网强制校验小米云签名证书。正确做法是先用手机蓝牙在米家 App 配网一次（无需小米网关），再用本工具扫码提取密钥，之后即可永久断网本地控制。
</details>

---

## 本地开发与测试

```bash
pip install -r requirements.txt
python3 -m unittest discover -s tests -v
```

测试套件覆盖 Bluetooth SIG Mesh v1.0.1 官方加密向量、MiBeacon v2–v5 本地解密、端到端 Fake ESPHome `:6053` Plaintext & Noise `NNpsk0` 握手、多代理选举与故障转移、MIoT-Spec v2 物模型、9 平台 HACS 集成、就近房间推断与开关误重置双通道自愈环回验证。

---

## English Summary

**esphome-xiaomi-mesh** turns stock ESP32s running **ESPHome `bluetooth_proxy` (`active: true`)** or Linux Bluetooth adapters into a local **Xiaomi BLE Mesh 1.0 / 2.0, MiBeacon (`0xFE95`), and Multi-Brand BLE** bridge for Home Assistant — coexisting cleanly with BTHome and existing HA integrations.

- **Companion Ecosystem**: Need whole-home Wi-Fi/HVAC/WebRTC/AI/energy management? Install **[UniHome](https://github.com/elvin-li/unihome)** alone (it already includes this Mesh proxy engine). Use **esphome-xiaomi-mesh** when you want a focused BLE/Mesh integration, standalone Docker + Web UI (`:18090`), HAOS Add-on, or a stateless `:6053` Linux proxy.
- **4 Deployment Options**:
  1. **HACS / Marketplace Integration (Recommended, requires Home Assistant `2026.9.0+`)**: Reuses HA's built-in `bluetooth` stack automatically — **never** add the same ESP32 to both HA's ESPHome integration and the direct `:6053` pool (ESPHome allows only one raw BLE advertisement subscriber).
  2. **Docker / Compose**: Slim `:latest` or Bluetooth-mounted `:ble` (`docker-compose.ble.yml`) with Web UI 2.0 (`:18090`) & HA MQTT Auto-Discovery.
  3. **HAOS Add-on**: `host_dbus: true` & `local_ble: true` out of the box (see [addon/DOCS.md](addon/DOCS.md)).
  4. **Stateless Linux `:6053` Proxy**: `docker-compose.proxy.yml` / `--proxy-only` exposing ESPHome Native API + Raw HCI `0x2A` RX/TX for N1/Pi/Armbian hosts.
- **Key Highlights (`v0.12.11`)**: MIoT-Spec BLE lock (`0x4A14`/`0x4E14`/`0x4A07`/`0x4E07`/`0x4C15`/`0x5015`/`0x5606` with model-aware V2/Lumi/Loock/OMS/4cs schemas), Linptech HS1BB2/ES5B & extended battery EIDs, sharded Xiaomi Cloud QR host allowlist & STS/LP disconnect hardening, `ExecuteServiceArgument` `sint32` field `5` fix, confirmed SEQ/IV persistence with fail-closed corrupt `.seq.json` protection & independent HA executor journal (`MeshSeqJournal`, no private HA `Store` internals), generation-token isolated `EspHomeProxyPool` reconnect/cleanup with equivalent `ProxyConfig` task retention, zero-gateway one-shot Mi Home QR key extraction, 4-tab Web UI 2.0 + SSE + POST offline component ZIP download, button-press switch discovery, Mesh group multicast (`0xC000–0xFEFF`) with member state aggregation, SIG Light HSL (`0x1307`), Q16.16 scaling (`zimi.plug.zncz01`), 256-SEQ block pre-reservation, multi-proxy cluster leader election & 25 ms co-TX, proximity & reverse proxy room HA Area assignment, factory-reset self-healing with Flex Mode & power-on restoration, non-destructive device bundle merge (`_merge_mesh_device_fields`), shared `protocol_core.py` golden vector parity, Linux 16-byte `hci_filter` & BLE 5.x Extended Advertising, ESPHome `2026.11+` `StringRef` compatibility in `xiaomi_mesh_adv`, 4,498-model MIoT-Spec v2 catalog (9 HA platforms), and multi-brand passive BLE (Xiaomi scales, Qingping, ATC1441/PVVX, BTHome v1/v2, SwitchBot).
- **Full Documentation**: [Installation Guide](docs/INSTALL.md) · [Tutorials](docs/TUTORIAL.md) · [FAQ](docs/FAQ.md).

---

## License / 许可协议

Copyright (c) 2026 elvin-li. All rights reserved.

本项目为 **源码公开・仅限个人非商用原样自用**（Source-Available, Personal Non-Commercial, No-Derivatives），**并非开源软件**。未经著作权人书面许可，禁止复制代码、私自修改衍生、再分发、发布第三方镜像/HACS/加载项仓库或用于任何商业用途（含硬件预装与收费代装）。完整条款见 [LICENSE](LICENSE)。

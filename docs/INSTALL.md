# ESPHome Xiaomi BLE Mesh 详细安装与部署手册 / Installation Guide

[中文安装指南](#中文安装指南) | [English Installation Guide](#english-installation-guide)

---

## 中文安装指南

### 1. 四种部署方式怎么选？

| 部署方式 | 适用场景 | 优点 | HA 实体接入方式 |
| --- | --- | --- | --- |
| **方式 A：HA HACS / Marketplace 原生集成（推荐）** | 已有 Home Assistant **`2026.9.0+`**（与在用 ESP32 同网段） | 直接复用 HA 内置 `bluetooth` 与已接入的 ESPHome 代理，**零 IP / 零 PSK 配置** | 原生 HA ConfigEntry（9 大平台实体） |
| **方式 B：Docker / Docker Compose（`:latest` / `:ble`）** | 独立 Linux 主机、NAS、N1/Armbian 电视盒子或无 HACS 环境 | 带独立四标签页 **Web UI 2.0（`:18090`）**；`:ble` 镜像直接驱动宿主机/USB 蓝牙 | 通过 HA MQTT 自动发现桥接 |
| **方式 C：HAOS 加载项（Add-on）** | 使用 Home Assistant OS 且偏好独立 Web UI 管理界面 | 默认开启 `host_dbus` + `local_ble`，自动探测盒子蓝牙并可一键回退 | 通过 HA MQTT 自动发现桥接 |
| **方式 D：Linux / N1 纯蓝牙代理（`:6053`）** | HA 跑在无蓝牙虚拟机上，手里有带蓝牙的 N1 / 树莓派 / Armbian | 把 Linux 主机变成标准 ESPHome `:6053` 代理（含 Raw HCI `0x2A` 收发），**无双控制器 SEQ 冲突** | 接入方式 A 的 HA / HACS 集成 |

> **生态避重提示**：如果你已经安装了 **[UniHome](https://github.com/elvin-li/unihome)**，它内部已经原生集成同源的小米 BLE Mesh 代理池与多品牌被动蓝牙能力，**无需再重复安装本集成**；如果你只想轻量、专注接入蓝牙/Mesh 设备，单装本集成即可。

---

### 2. 方式 A：Home Assistant HACS / Marketplace 原生集成（最推荐）

**前置要求**：Home Assistant `2026.9.0` 或更高版本。

1. 点击一键按钮添加仓库（或进入 HACS → 右上角菜单 → **自定义存储库**，填入 `https://github.com/elvin-li/esphome-xiaomi-mesh`，类别选择 **Integration**）：

   [![Open your Home Assistant instance and open a repository inside the Home Assistant Community Store.](https://my.home-assistant.io/badges/hacs_repository.svg)](https://my.home-assistant.io/redirect/hacs_repository/?owner=elvin-li&repository=esphome-xiaomi-mesh&category=integration)

2. 搜索并下载 **ESPHome Xiaomi BLE Mesh**，然后 **重启 Home Assistant**。
3. 点击一键添加集成按钮（或 **设置 → 设备与服务 → 添加集成 → 搜索 `ESPHome Xiaomi BLE Mesh`**）：

   [![Open your Home Assistant instance and start setting up a new integration.](https://my.home-assistant.io/badges/config_flow_start.svg)](https://my.home-assistant.io/redirect/config_flow_start/?domain=esphome_xiaomi_mesh)

4. 在配置向导选择 **「米家扫码一键提取」**（最推荐），或填入已有 `NetKey` / `AppKey` / JSON。

> [!WARNING]
> **切勿重复添加同一台 ESP32（避免蓝牙广播订阅冲突）**
> ESPHome `bluetooth_proxy` 同一时间只允许 **1 个客户端**订阅原始 BLE 广播。如果某台 ESP32 已经接入了 Home Assistant 官方「ESPHome 集成」，`esphome_xiaomi_mesh` 会自动通过 HA 内置 `bluetooth` 栈复用它——**请保持 HACS 集成里的直连 `:6053` 代理池为空，不要再把同一台 ESP32 IP 加进去**，否则会导致广播丢包并触发 HA Repairs 冲突告警。

---

### 3. 方式 B：Docker / Docker Compose（独立 Web UI `:18090` + HA MQTT）

#### 3.1 轻量版（`:latest`，使用 ESP32 蓝牙代理）

```bash
git clone https://github.com/elvin-li/esphome-xiaomi-mesh.git
cd esphome-xiaomi-mesh
docker compose up -d
```

#### 3.2 蓝牙挂载版（`:ble`，复用 N1 / Armbian / 迷你主机本机或 USB 蓝牙）

```bash
docker compose -f docker-compose.ble.yml up -d
```

`docker-compose.ble.yml` 基于 `ghcr.io/elvin-li/esphome-xiaomi-mesh:ble`（内置 `dbus` + `bleak`），挂载 `/run/dbus:/run/dbus:ro` 并默认开启 `EXM_LOCAL_BLE=true`。直接 Python 运行可执行 `pip install ".[ble]"` 或 `pip install -r requirements-ble.txt`。

启动后打开浏览器访问 `http://<你的IP>:18090` 完成向导与 MQTT Broker 配置。

---

### 4. 方式 C：Home Assistant OS 加载项（Add-on）

1. 一键添加加载项仓库（或 **设置 → 加载项 → 加载项商店 → 仓库** 手动添加 `https://github.com/elvin-li/esphome-xiaomi-mesh`）：

   [![Open your Home Assistant instance and show the add add-on repository dialog with a specific repository URL pre-filled.](https://my.home-assistant.io/badges/supervisor_add_addon_repository.svg)](https://my.home-assistant.io/redirect/supervisor_add_addon_repository/?repository_url=https%3A%2F%2Fgithub.com%2Felvin-li%2Fesphome-xiaomi-mesh)

2. 安装并启动 **ESPHome Xiaomi BLE Mesh**（默认开启 `host_dbus: true` 与 `local_ble: true`，若宿主机无蓝牙会自动安静回退或在加载项选项中关闭 `local_ble`）。
3. 点击 **打开 Web UI**（端口 `18090`）完成配对。

---

### 5. 方式 D：N1 / 树莓派 / Armbian Linux 纯蓝牙代理模式（`:6053`）

适合 **HA 跑在无蓝牙虚拟机上**，想把闲置 N1 / 树莓派 / Armbian 变成一台「超级 ESP32 蓝牙代理」供 HA 使用（不运行控制器与 Web UI，避免双控制器 SEQ 冲突）：

```bash
docker compose -f docker-compose.proxy.yml up -d
```

直接 Python 运行可执行 `esphome-xiaomi-mesh --proxy-only --proxy-port 6053`。
- 默认带 `NET_RAW` + `NET_ADMIN` 权限，自动启用 Linux Raw HCI **`0x2A` 广播接收 + `send_mesh_pdu` 主动发射**（即使全屋都是单火开关无 `0x1828` 常电节点也能直接控全屋）。
- 在 HA 中 **仅需二选一** 接入 `<N1_IP>:6053`（不要两边都加）：
  1. 直接添加到 HA **设置 → 设备与服务 → ESPHome**（推荐，HACS 集成会自动复用）；
  2. 或在 HACS `esphome_xiaomi_mesh` 集成的直连代理池中填入 `<N1_IP>:6053`。

---

### 6. ESP32 代理固件配置（标准版 vs `xiaomi_mesh_adv` `0x2A` 发射器）

#### 6.1 标准蓝牙代理（95%+ 家庭适用，零自定义代码）

完整模板见 [`esphome/examples/stock_bluetooth_proxy.yaml`](../esphome/examples/stock_bluetooth_proxy.yaml)：

```yaml
esp32_ble_tracker:
  scan_parameters:
    active: true
    interval: 320ms
    window: 160ms

bluetooth_proxy:
  active: true
```

#### 6.2 增强版 `0x2A` ADV-Bearer 主动直发（附近无 `0x1828` 常电 GATT 节点时使用）

如果家里全是单火开关，或者部分 Mesh 2.0 开关未开放 `0x1828` GATT Proxy，只需选 **1 台** ESP32（或直接刷入预编译固件的 **[大金 BRY88AB151K](https://github.com/elvin-li/esphome-daikin-bry88ab151k)**）启用 `xiaomi_mesh_adv` 组件（完整配置见 [`esphome/examples/adv_bearer_proxy.yaml`](../esphome/examples/adv_bearer_proxy.yaml)）：

```yaml
external_components:
  - source: github://elvin-li/esphome-xiaomi-mesh@main
    components: [xiaomi_mesh_adv]

xiaomi_mesh_adv:
  id: xiaomi_mesh_adv_tx
  tx_duration_ms: 120

api:
  actions:
    - action: send_mesh_pdu
      variables:
        pdu_hex: string
      then:
        - lambda: |-
            id(xiaomi_mesh_adv_tx).send_mesh_pdu_hex(pdu_hex);
```

- 在 **Web UI「ESP 发射组件与代理部署」** 或 **HACS 集成「选项 → 生成 ESPHome 发射器 YAML」** 内，可直接选主板型号（ESP32 / C3 / S3 / C6 / WT32-ETH01 / Olimex PoE）一键生成 YAML 或下载离线 `xiaomi_mesh_adv.zip` 组件包。
- **互斥禁忌**：`xiaomi_mesh_adv` 直接操作底层 BLE 广播槽位，**禁止**在同一份 YAML 中同时启用 `esp32_ble_server`、`esp32_ble_beacon` 或 `esp32_improv`（已支持 ESPHome `2026.11+` `StringRef` 重载）。

---

### 7. 升级与卸载

- **HACS**：在 HACS 更新后重启 HA；
- **Docker**：`docker compose pull && docker compose up -d`（持久化数据在 `./data/config.json`）；
- **卸载**：HACS 在集成页面删除 ConfigEntry 与仓库并重启 HA；Docker 执行 `docker compose down`。

---

## English Installation Guide

1. **Choose a Mode**:
   - **Option A — HACS / Marketplace Integration (Recommended, HA `2026.9.0+`)**: Reuses HA's built-in `bluetooth` stack and already-added ESPHome proxies automatically. **Do not** add the same ESP32 to the direct `:6053` pool if it is already in HA's official ESPHome integration (ESPHome allows only 1 raw BLE advertisement subscriber).
   - **Option B — Docker / Compose**: `docker compose up -d` (or `docker compose -f docker-compose.ble.yml up -d` for host/USB Bluetooth with `/run/dbus`), then configure at `http://<IP>:18090` + HA MQTT.
   - **Option C — HAOS Add-on**: Add `https://github.com/elvin-li/esphome-xiaomi-mesh` to the Add-on Store and install **ESPHome Xiaomi BLE Mesh**.
   - **Option D — Stateless Linux `:6053` Proxy**: `docker compose -f docker-compose.proxy.yml up -d` (turns an N1 / Raspberry Pi / Armbian box into a remote ESPHome proxy with optional Raw HCI `0x2A` RX/TX).
2. **ESPHome Proxy YAML**: Use [`esphome/examples/stock_bluetooth_proxy.yaml`](../esphome/examples/stock_bluetooth_proxy.yaml) for most setups, or [`esphome/examples/adv_bearer_proxy.yaml`](../esphome/examples/adv_bearer_proxy.yaml) (`xiaomi_mesh_adv`) when no `0x1828` GATT proxy node is nearby (never combine `xiaomi_mesh_adv` with `esp32_ble_server`, `esp32_ble_beacon`, or `esp32_improv`).

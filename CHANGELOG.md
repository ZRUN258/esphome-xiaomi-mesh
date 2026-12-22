# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [1.1.13] - 2026-12-22

### Fixed
- Sync `smarthome-core` (`b9fbe36`): honor SIG Mesh transition target fields (`0x8204`, `0x8208`, `0x824E`, `0x8260`, `0x8266`) inside native `MeshRuntimeCore`, expose `0x8208` `target_level`, and share `is_pct_sig_lightness_model` (`wy0*`).
- Diagnostics (`Issue #8`): attach per-proxy `device_rssi` & `unhandled_eids` to `mibeacon_device` diagnostics and expose redacted `last_tx_proxy` / `last_tx_bearer` alongside RX `last_proxy` / `last_bearer` on `mesh_device` diagnostics.

## [1.1.12] - 2026-12-21

### Added & Changed
- **顶层架构重构与双树零漂移同步**：将 6,339 行的 `XiaomiMeshCoordinator` 拆分为 `CoordinatorPersistenceMixin`（`_coord_persistence.py`）、`CoordinatorRoomProximityMixin`（`_coord_rooms.py`）、`CoordinatorClusterHealthMixin`（`_coord_cluster_health.py`）与 `CoordinatorProvisioningSelfHealMixin`（`_coord_provisioning.py`）四大高内聚领域模块；新增 `scripts/sync_shared_modules.py`（`--sync` / `--check`）统一维护 13 组 `xiaomi_mesh/` 与 `custom_components/` 共享模块字节级一致。
- **高频热路径全面 Rust 化（`smarthome-core@b3a97fd`）**：在 `py-bridge` 导出并接入 `EsphomeStreamCodec`（ESPHome TCP `:6053` 原生 Noise `NNpsk0` 握手与批量帧解码）、`bthome_parse_service_data`（BTHome v1/v2 + AES-128-CCM 原生解析）、`mesh_core::classify`（零分配毫米波常电雷达/低功耗分类与供电判定）、`TelemetryGate` / `should_suppress_jitter` 及 `atomic_write_if_changed`。
- **SSD/eMMC 硬盘磨损与资源占用治理**：SEQ 预留步长 `_SEQ_BLOCK_RESERVE` 由 `256` 提升至 `4096`（SEQ 落盘次数降低 16 倍），非紧急定时刷盘在 `.seq.json` 已落盘且元数据摘要未变时跳过重写 HA `.storage` 大 JSON；修复 `sensor.py`、`binary_sensor.py`、`event.py` 子类覆盖父类 `_unrecorded_attributes` 的继承阴影问题；在 `_CoalescedEntityMixin` 与 `HaMqttBridge` 启用 60 秒亚阈值遥测死区抑制；`KeyStore` 与 `miot_spec` 缓存接入原生 `atomic_write_if_changed` 跳过内容未变写盘。
- **Web 控制台视觉升级**：优化吸顶毛玻璃顶栏、圆角分段标签栏、表格 `tabular-nums` 数字对齐与行悬停层次。

## [1.1.11] - 2026-12-21

### Added
- **Rust 原生 BTHome v1/v2 解码与 Mesh 健康分位数原语（`smarthome-core@aa205d8`）**：升级共享内核至 `aa205d8`，启用 `mesh-core` 的 `bthome` 与 `health` 特性，并在 `py-bridge`（`xiaomi_mesh_native`）导出 `bthome_parse_service_data`、`bthome_resolve_mac_be`、`mesh_health_percentile`、`mesh_health_silence_timeout`、`mesh_health_probe_timeout` 原生函数。

### Fixed
- **未验证 BLE Mesh 探测候选轮换、指数退避与长静默离线收敛（`mesh/health.py`）**：未验证 `(siid, piid)` 探测超时后递增 `fail_count` 自动轮换候选属性，全候选试遍后按指数退避收敛探测频率，并在持续无线电静默超过 `unverified_offline_timeout_s`（默认 900s）后准确收敛至 `OFFLINE`（`unverified_silence_timeout`），避免断电常电设备长期滞留伪在线。

## [1.1.10] - 2026-12-21

### Fixed
- **修复 HAOS Add-on Ingress Web UI 无法打开（502 / 拒连）**：在 `host_network: true` 且默认 `allow_lan_access: false` 时，`hassio_supervisor`（`172.30.32.2`）需经网桥 IP `172.30.32.1` 访问 Add-on，仅绑定 `127.0.0.1` 会导致 Ingress 连接被拒绝。现改为 Add-on 监听 `0.0.0.0` 并通过 `EXM_WEB_ALLOW_LAN=0` 在 HTTP 服务端严格限制仅允许回环与 `trusted_proxies`（默认 `172.30.32.2`）访问，局域网直连返回 `403 Forbidden`（写入前排空缓冲并执行 `SHUT_WR` 半关闭，避免 Linux 端触发 `ECONNRESET`），兼顾 Ingress 可用性与 LAN 隔离。
- **对齐共享内核 `smarthome-core@052c122`**：同步 Round 5 安全与稳定性加固（`tls-psk` 密钥零化、严格校验与健壮性修复）。

## [1.1.9] - 2026-12-20

### Security
- **Web UI 认证引导、Ingress 可信代理校验与登录弹窗（EXM-01）**：默认自动生成并持久化 `0600` 权限令牌文件（Add-on 路径 `/data/.web_auth_token`，独立模式 `<config_dir>/web_auth_token`）并在启动日志打印精确路径（不打印明文令牌）；仅信任来自受信任 Supervisor Ingress 代理（默认 `172.30.32.2`，支持 `trusted_proxies` / `EXM_TRUSTED_PROXIES` 配置）且携带合法 `X-Ingress-Path` 的请求，拒绝任意来源伪造请求头；前端新增登录弹窗在 `401` 时通过 `/api/auth/session` 交换 `HttpOnly; SameSite=Strict` 会话 Cookie 并自动重试请求。

### Fixed
- **统一设备单播地址段校验（EXM-02）**：在运行态与 HACS 共享的 `validate_device_unicast_span()` 及导入、添加、编辑、配网、改密钥/轮换地址、启动校验中，统一拒绝 `< 0x0002`、`0x0001`、`0x7F00..0x7FFF`、超过 `0x7FFF` 以及与控制器地址重叠的设备 element span。
- **非 hub 实体 `unique_id` 按配置项隔离与原地迁移（EXM-03）**：所有平台非 hub 设备实体改用 `<domain>_<entry_id>_<suffix>`，并在 `async_setup_entry` 平台加载前原地迁移旧版无作用域注册表条目，避免单实例升级重复与跨实例碰撞。
- **原子更新配置项 `entry.unique_id`（EXM-04）**：选项流修改 `NetKey` 或控制器单播地址时校验冲突后原子更新 `entry.unique_id`，避免旧身份被假占用。
- **BTHome v2 解析修复（EXM-05）**：在运行态 `xiaomi_mesh/mibeacon.py` 与 HACS `mesh/_mibeacon.py` 中补充 `0x3A 0x81 -> "hold_release"`，并将 `_BTHOME_SKIP_SIZES[0x44]` 从 `4` 修正为 `2`（uint16）。

## [1.1.8] - 2026-12-20

### Security
- **Web UI 默认回环监听与强制鉴权（EXM-01）**：默认绑定 `127.0.0.1` 并移除开放式 `webui` 入口，新增 `allow_lan_access` / `web_auth_token` 选项；所有 API 端点强制 Bearer 或会话 Cookie（`HttpOnly; SameSite=Strict`）鉴权，禁用 `GET /api/export`（改为受鉴权 `POST /api/export`）并脱敏配置快照中的 `auth_token`。
- **Proxy-only 模式 PSK 与客户端上限加固（EXM-02）**：非回环监听拒绝无 Noise PSK 启动（支持显式自动生成 32 字节 Base64 PSK），`docker-compose.proxy.yml` 强制要求 `EXM_PROXY_PSK` 并实施全局与单 IP 连接上限。
- **Web UI 并发有界化与慢客户端超时（EXM-03）**：引入有界工作线程池、单来源并发上限与慢客户端超时，防止连接耗尽。

### Fixed
- **Home Assistant 配置流与路由唯一性加固（EXM-04..06 / EM-06）**：拒绝重复控制器配置项（`EXM-04`）；配置下发前持久化临时设备与 `DevKey`（`EXM-05`）；在 `MeshEngine`、配置包与协调器中统一校验 DID/MAC/单播地址段冲突并创建 Repair Issue（`EXM-06` / `EM-06`）。
- **MiBeacon 按钮触发器与占用传感器判定修复（EXM-07 / EXM-08）**：`device_trigger.py` 依据实体实际能力暴露 `single`/`double`/`long`（兼容旧别名）；仅对显式声明占用/人体的设备创建占用二元传感器并避免全局保留 `(2, 1)`。
- **`s1(memoryview)` 与 `bytearray` 兼容**：`protocol_core.s1()` 及其 HACS 镜像副本在调用原生 Rust 函数前强制执行 `bytes(m)` 转换。

## [1.1.7] - 2026-12-18

### Changed
- **同步 `smarthome-core@d706d0b`**：合入 MQTT QoS 2 所有权防分裂、IPv6 方括号主机规范化、BLE/IoHub 事件排序与队列边界等底层共享内核稳定性加固（零新增外部 crate）。

## [1.1.6] - 2026-12-18

### Fixed
- **SIG Mesh `0..100` 亮度刻度兼容（#9 / #11）**：针对 `lemesh.light.wy0c09`、`lemesh.light.wy0c15`、`lemesh.light.wy0d02`、`trzn.light.wy0a01` 及同构分组，`0x824C`/`0x824D`/`0x824E`/`0x825F`/`0x8260` 亮度直接按 `0..100` 编解码（`0x8277`/`0x8278` HSL 仍保持 16 位 `0..65535`），避免发送 `16384` 等 16 位值在约 6 秒后被灯具固件规整回 `1%`；同时收紧运行时 `0..100` 自动识别（15 秒回显窗口 + `u16_seen` 保护 + 异常 16 位回升自动回退）并在 `MeshDevice` 与协调器存储中持久化 `sig_lightness_scale`。
- **Mesh 收发与过滤 Debug 日志**：开启 `debug` 日志后输出 `Mesh TX` / `Mesh RX`、异常小 `0x824E`/`0x8260` 过滤与 `0..100` 自动识别/回退日志。

### Changed
- **BLE Mesh 目录同步（`miot-catalog@996ec56`）**：更新 `rust/assets/miot_mesh_catalog.json.gz` 中 7 个型号的 URN v2 升级记录（`kjy.light.wy0a03`、`linp.switch.qh1db1`/`db2`/`db4`、`manew.light.wy0a01`、`vidon.avamp.wd2`、`wlg.light.wy0a04`）。

## [1.1.5] - 2026-12-17

### Added & Improved
- **底层共享内核升级至 `smarthome-core@a3050f3`**：同步 `catalog-engine`、`mesh-core`、`mesh-proto` 与 `xiaomi-cloud-auth` 的并发与 UTF-8 安全加固、Cargo Feature 剪枝、`Rc4Keystream::apply_advance`，以及 Round 3/4 审计修复。
- **自动化发布说明与版本对齐**：引入 `CHANGELOG.md` 并在 GitHub Release 自动附带更新日志（`4eb3591`）；统一集成 `manifest.json`、HAOS 加载项与 Rust Workspace 版本至 `1.1.5`。

### Fixed
- **SIG Mesh 调光过渡与异常亮度过滤（#10）**：在 `0x2A` 状态回流时保留过渡目标状态，并过滤异常极小的 `0x824E` 亮度上报值（`9f7f618`）。
- **MiBeacon / Mesh 安全加固**：在底层 `mesh-core` 与 `mesh-proto` `runtime_core` 中拒绝无对象载荷的加密帧与未展开或原始切片形式的占位 `bindkey` / `beaconkey`，加固 RPL/SAR 防重放与 `IV=0` 校验。

## [1.1.4] - 2026-12-16

### Added & Improved
- **底层共享内核升级至 `smarthome-core@a58049d`**：加固 TLS 传输、RPL 防重放、SAR 分片重组与 HCI-tap 解码，完善零拷贝流解码并消除 Clippy 告警。
- **PyO3 原生桥接与 BLE 广播解码提速**：在 `xiaomi_mesh_native` 新增 `py_decode_esphome_raw_advs`，直接在 Rust 侧批量解码 ESPHome 原始 BLE 广播并接入 `_esphome_api.py` 与 `xiaomi_mesh/esphome_api.py`；新增 `MeshEngine.build_control_network_pdus` 封装 SIG Mesh `CTL=1` 控制网络 PDU，并补充 `286` 行端到端 Rust 核心回归测试（`tests/test_rust_core_e2e.py`）。

### Fixed
- **PyO3 运行时并发安全**：`MeshRuntime` 锁获取统一改为返回 `PyResult`（避免 Poison panic），补齐并规范化 `ingest_ble_adv_with_status`、`reserve_seq_block`、`proxy_rssi_map` 等接口边界。
- **协调器与 MiBeacon 安全加固**：强化已配置 `bindkey` 设备的明文欺骗帧拦截，拆分 `_handle_pool_mibeacon` 回调，并修复 `config_flow.py` 对历史 `beaconkey` 与 `bindkey` 字段的兼容读取。
- **事件循环与生命周期清理**：`MeshSeqJournal` 将 `path.exists()` 检查移入 executor 线程消除事件循环阻塞；`EspHomeProxyPool` 停止时主动取消所有挂起的 `_event_waiters` 与 `_adv_probe_hook` 等待器。
- **Home Assistant 2026.9+ 单位枚举与版本对齐**：`sensor.py` 统一采用 `UnitOfMass`、`UnitOfConductivity`、`CONCENTRATION_MILLIGRAMS_PER_CUBIC_METER`、`UnitOfEnergy` 标准枚举；同步 `xiaomi_mesh/__init__.py` 与 HACS 测试版本至 `1.1.4`。

## [1.1.3] - 2026-12-16

### Added & Improved
- **升级至 `smarthome-core@c46cd54`**：修复 4 项运行时与目录缓存审计问题，并暴露目录缓存与路由健康增量统计。
- **增量同步接口**：`MeshRuntime` 新增 `unregister_mesh_device`、`unregister_mibeacon_key`、`set_proxy_state`、`remove_proxy`、`network_generation` 原生接口，协调器改为按变更增量同步，避免全量重建状态。
- **目录内存遥测**：诊断快照新增 `catalog_entry_cached_bytes`、`catalog_block_cached_bytes` 与 `catalog_block_allocated_bytes` 指标，并新增 `194` 行 Rust 核心端到端测试。

## [1.1.2] - 2026-12-15

### Added & Improved
- **模块化 Rust 瘦身（`smarthome-core@e3aa8f3`）**：按功能裁剪 Cargo Feature 并移除未使用的 `reqwest` 依赖，`esphome_xiaomi_mesh.zip` 通用包由 `11.95 MB` 降至 `7.91 MB`，单架构精简包降至 `1.87–2.09 MB`。
- **全架构 PEP 427 `abi3` Wheel 与精简市场包模式**：新增 `scripts/build_native_wheel.py` 与 `scripts/build_release_zips.py` 精简打包模式（为 PyPI Wheel 发布做好基础支持）。

### Fixed
- 修复 PyO3 FFI、ESP32 `xiaomi_mesh_adv` 组件、云端认证及协调器中的多处运行时边界问题，并更新性能基准数据。

## [1.1.1] - 2026-12-15

### Added & Improved
- **品牌图标套件**：新增 HA `brand/` 浅/深色高低分屏图标资产与 `addon/icon.png` / `addon/logo.png`。
- **全架构分包与底层核心**：新增 6 个单架构精简 Zip 发布包；底层共享核心同步 `smarthome-core@01d0566`（`UHCB-v2`）。

## [1.1.0] - 2026-12-15

### Added
- 引入 `elvin-li/smarthome-core@f04b780` 共享纯 Rust 内核与 `UHCB` 规格目录索引。

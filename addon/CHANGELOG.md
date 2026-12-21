# Changelog

## 1.1.11

- 升级共享 Rust 内核至 `smarthome-core@aa205d8`，导出原生 BTHome v1/v2 + AES-128-CCM 解码与 BLE Mesh 自适应分位数健康计算原语。
- 修复未验证 BLE Mesh 探测属性超时后的候选轮换、指数退避及长静默离线收敛（`unverified_silence_timeout`）。

## 1.1.10

- 修复 HAOS Add-on 升级至 `1.1.9` 后开启 Ingress 网页打不开的问题：`host_network: true` 且 `allow_lan_access: false` 时改为监听 `0.0.0.0` 并通过 `EXM_WEB_ALLOW_LAN=0` 在服务端仅放行回环与 `trusted_proxies`（默认 `172.30.32.2`），局域网直连拒绝为 `403`（排空缓冲并干净半关闭连接），恢复 HA 侧边栏访问同时保持 LAN 隔离。
- 对齐共享内核 `smarthome-core@052c122`（Round 5 安全与稳定性加固）。

## 1.1.9

- 安全与审计修复（EXM-01..05）：Web UI 支持 `0600` 令牌文件持久化与启动路径日志、受信任 HA Ingress 代理校验（默认 `172.30.32.2`）与前端登录弹窗自动交换会话重试；统一拒绝与 `0x0001` / 控制器地址 / `0x7F00..0x7FFF` 重叠的设备地址段；按配置项作用域隔离非 hub 实体 `unique_id` 并原地迁移旧注册表条目；修改 `NetKey` 或控制器地址时原子更新 `entry.unique_id`；修复 BTHome `0x3A 0x81` (`hold_release`) 与 `0x44` 跳字节长度（4 -> 2）。

## 1.1.8

- Round 2 安全与 HA 审计修复（EXM-01..08、EM-06）：Web UI 默认回环监听并强制 Bearer/Cookie 鉴权、新增 `allow_lan_access` / `web_auth_token` 选项；Proxy-only 非回环强制 Noise PSK 与单 IP 连接限制；Web UI 有界线程池与慢客户端超时；拦截重复控制器、配网前持久化临时设备与 `DevKey`、校验 DID/MAC/单播地址段冲突；修复 MiBeacon 按钮触发器能力匹配与占用传感器误创建。
- 修复 `protocol_core.s1()` 对 `memoryview` / `bytearray` 输入的 `bytes(m)` 转换兼容（含 HACS 镜像同步）。

## 1.1.7

- 底层共享内核升级至 `smarthome-core@d706d0b`（MQTT QoS 2 所有权防分裂、IPv6 方括号主机规范化、IoHub 事件排序与底层稳定性加固，零新增外部依赖）。

## 1.1.6

- 修复 SIG Mesh `0..100` 百分比刻度灯具（`lemesh.light.wy0c09`/`wy0c15`/`wy0d02`、`trzn.light.wy0a01`）调光后约 6 秒跌回 `1%` 问题，收紧并持久化运行时 `0..100` 识别与异常回退（#9 / #11），补充 `Mesh TX` / `Mesh RX` 与过滤调试日志。
- 同步 `miot-catalog@996ec56` 7 个 BLE Mesh 型号 URN v2 更新。

## 1.1.5

- 底层共享内核升级至 `smarthome-core@a3050f3`（并发/UTF-8 加固、`Rc4Keystream::apply_advance`、RPL/SAR/`IV=0` 校验、无对象载荷加密帧及原始占位 `beaconkey` 拦截与 Round 3/4 审计修复）。
- 修复 SIG Mesh `0x2A` 过渡目标状态保留与异常极小 `0x824E` 值过滤（#10），并对齐版本至 `1.1.5`。

## 1.1.4

- 底层共享内核升级至 `smarthome-core@a58049d`（加固 TLS、RPL 防重放、SAR 分片重组、HCI-tap 与零拷贝流解码）。
- 新增 Rust 侧 ESPHome BLE 原始广播批量解码（`py_decode_esphome_raw_advs`）与 SIG Mesh `CTL=1` 控制网络 PDU 封装（`build_control_network_pdus`）。
- 加固 `MeshRuntime` 并发锁、`bindkey` 明文防欺骗、代理池卸载取消等待器及 `MeshSeqJournal` 异步文件检查，并统一 HA 2026.9+ 传感器标准单位枚举。

## 1.1.3

- 升级至 `smarthome-core@c46cd54`，修复 4 项运行时与目录缓存审计问题。
- 新增 `MeshRuntime` 设备/代理增量同步接口与诊断快照目录内存遥测指标。

## 1.1.2

- 升级至 `smarthome-core@e3aa8f3`，通过细粒度 Cargo Feature 裁剪显著减小通用包（`7.91 MB`）与单架构包（`1.87–2.09 MB`）体积。
- 新增按架构编译 `abi3` Wheel 与精简打包模式，并修复 FFI、ESP32 `xiaomi_mesh_adv` 与协调器边界问题。

## 1.1.1

- 新增 Home Assistant 集成品牌图标与 HAOS Add-on 图标套件，提供 6 架构分包下载并同步 `smarthome-core@01d0566`（`UHCB-v2`）。

## 1.1.0

- 引入 `elvin-li/smarthome-core@f04b780` 共享纯 Rust 内核。

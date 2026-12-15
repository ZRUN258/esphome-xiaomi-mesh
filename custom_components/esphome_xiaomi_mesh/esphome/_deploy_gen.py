"""ESPHome `xiaomi_mesh_adv` firmware YAML generator, offline ZIP bundler, and Docker proxy generator."""
from __future__ import annotations

import base64
import io
import re
import secrets
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

_NODE_NAME_RE = re.compile(r"[^a-z0-9-]+")
_B64_32_RE = re.compile(r"^[A-Za-z0-9+/]{43}=$")
_SECRET_REF_RE = re.compile(r"^!secret[ \t]+[A-Za-z0-9_.-]+$")
_SAFE_IMAGE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/:@-]{0,254}$")


@dataclass(frozen=True, slots=True)
class BoardProfile:
    """Hardware profile for generating an ESPHome `xiaomi_mesh_adv` node configuration."""

    key: str
    label: str
    board: str
    variant: str
    network: str = "wifi"
    ethernet_block: str = ""


BOARD_PROFILES: dict[str, BoardProfile] = {
    "esp32dev": BoardProfile(
        key="esp32dev",
        label="ESP32 通用开发板 (ESP32-WROOM / esp32dev)",
        board="esp32dev",
        variant="esp32",
    ),
    "esp32c3": BoardProfile(
        key="esp32c3",
        label="ESP32-C3 SuperMini / DevKitM (esp32-c3-devkitm-1)",
        board="esp32-c3-devkitm-1",
        variant="esp32c3",
    ),
    "esp32s3": BoardProfile(
        key="esp32s3",
        label="ESP32-S3 DevKitC (esp32-s3-devkitc-1)",
        board="esp32-s3-devkitc-1",
        variant="esp32s3",
    ),
    "esp32c6": BoardProfile(
        key="esp32c6",
        label="ESP32-C6 DevKitC (esp32-c6-devkitc-1)",
        board="esp32-c6-devkitc-1",
        variant="esp32c6",
    ),
    "xiao_esp32c3": BoardProfile(
        key="xiao_esp32c3",
        label="Seeed Studio XIAO ESP32-C3",
        board="seeed_xiao_esp32c3",
        variant="esp32c3",
    ),
    "xiao_esp32s3": BoardProfile(
        key="xiao_esp32s3",
        label="Seeed Studio XIAO ESP32-S3",
        board="seeed_xiao_esp32s3",
        variant="esp32s3",
    ),
    "m5stack_atom": BoardProfile(
        key="m5stack_atom",
        label="M5Stack Atom Lite / Matrix (m5stack-atom)",
        board="m5stack-atom",
        variant="esp32",
    ),
    "wt32_eth01": BoardProfile(
        key="wt32_eth01",
        label="WT32-ETH01 有线以太网 + ESP32 蓝牙代理",
        board="wt32-eth01",
        variant="esp32",
        network="ethernet",
        ethernet_block=(
            "ethernet:\n"
            "  type: LAN8720\n"
            "  mdc_pin: GPIO23\n"
            "  mdio_pin: GPIO18\n"
            "  clk:\n"
            "    pin: GPIO0\n"
            "    mode: CLK_EXT_IN\n"
            "  phy_addr: 1\n"
            "  power_pin: GPIO16\n"
        ),
    ),
    "olimex_poe": BoardProfile(
        key="olimex_poe",
        label="Olimex ESP32-POE-ISO 有线 PoE 蓝牙代理",
        board="esp32-poe-iso",
        variant="esp32",
        network="ethernet",
        ethernet_block=(
            "ethernet:\n"
            "  type: LAN8720\n"
            "  mdc_pin: GPIO23\n"
            "  mdio_pin: GPIO18\n"
            "  clk:\n"
            "    pin: GPIO17\n"
            "    mode: CLK_OUT\n"
            "  phy_addr: 0\n"
            "  power_pin: GPIO12\n"
        ),
    ),
}

_EMBEDDED_INIT_PY = '''"""Optional ESPHome external component for raw SIG BLE Mesh AD Type 0x2A (Mesh Message) TX."""
import esphome.codegen as cg
import esphome.config_validation as cv
from esphome.components import esp32, esp32_ble
from esphome.const import CONF_ID

DEPENDENCIES = ["esp32_ble"]
CONFLICTS_WITH = ["esp32_ble_beacon", "esp32_ble_server", "esp32_improv"]
CODEOWNERS = ["@elvin-li"]

CONF_TX_DURATION_MS = "tx_duration_ms"
CONF_REPEAT_COUNT = "repeat_count"
CONF_BLE_ID = getattr(esp32_ble, "CONF_BLE_ID", "ble_id")

xiaomi_mesh_adv_ns = cg.esphome_ns.namespace("xiaomi_mesh_adv")
XiaomiMeshAdvComponent = xiaomi_mesh_adv_ns.class_("XiaomiMeshAdvComponent", cg.Component)

CONFIG_SCHEMA = cv.All(
    cv.Schema(
        {
            cv.GenerateID(): cv.declare_id(XiaomiMeshAdvComponent),
            cv.GenerateID(CONF_BLE_ID): cv.use_id(esp32_ble.ESP32BLE),
            cv.Optional(CONF_TX_DURATION_MS, default=120): cv.int_range(min=20, max=500),
            cv.Optional(CONF_REPEAT_COUNT, default=1): cv.int_range(min=1, max=5),
        }
    ).extend(cv.COMPONENT_SCHEMA),
    cv.only_on_esp32,
)


async def to_code(config):
    var = cg.new_Pvariable(config[CONF_ID])
    await cg.register_component(var, config)
    cg.add(var.set_tx_duration_ms(config[CONF_TX_DURATION_MS]))
    cg.add(var.set_repeat_count(config[CONF_REPEAT_COUNT]))
    if hasattr(esp32_ble, "register_gap_event_handler"):
        # ESPHome 2026.x+ registers GAP callbacks via static slot codegen (no virtual GAPEventHandler)
        parent = await cg.get_variable(config[CONF_BLE_ID])
        esp32_ble.register_gap_event_handler(parent, var)
        cg.add_define("USE_XIAOMI_MESH_ADV_STATIC_GAP_CB")
    # Enable Bluedroid BLE 4.2 raw advertising APIs on ESP-IDF 5.x (C3/S3/C6)
    esp32.add_idf_sdkconfig_option("CONFIG_BT_BLE_42_FEATURES_SUPPORTED", True)
    esp32.add_idf_sdkconfig_option("CONFIG_BT_BLE_42_ADV_EN", True)
'''

_EMBEDDED_HEADER_H = r'''#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>
#include "esphome/core/component.h"
#if defined(__has_include) && __has_include("esphome/core/string_ref.h")
#include "esphome/core/string_ref.h"
#define XIAOMI_MESH_ADV_HAS_STRING_REF 1
#endif

#ifdef USE_XIAOMI_MESH_ADV_RUST_FFI
#include "xiaomi_mesh_adv_rust_ffi.h"
#endif

#if defined(USE_ESP32) && defined(CONFIG_BT_BLUEDROID_ENABLED)
#include "esphome/components/esp32_ble/ble.h"
#include <esp_gap_ble_api.h>
#endif

namespace esphome {
namespace xiaomi_mesh_adv {

enum class AdvTxState : uint8_t {
  IDLE = 0,
  CONFIGURING_DATA,
  STARTING,
  ADVERTISING,
  STOPPING,
};

#ifndef USE_XIAOMI_MESH_ADV_RUST_FFI
struct AdvFrame {
  static constexpr size_t MAX_PDU_LEN = 29;
  uint8_t data[MAX_PDU_LEN]{};
  uint8_t len{0};
  uint16_t duration_ms{0};  // 0 = use tx_duration_ms_
};

/// Zero-heap-allocation fixed circular queue for raw AD Type 0x2A Mesh PDUs.
template <typename T, uint8_t N>
class StaticRingQueue {
 public:
  bool push_overwrite(const T &item) {
    uint8_t slot;
    bool clean = true;
    if (this->count_ >= N) {
      slot = this->head_;
      this->head_ = static_cast<uint8_t>((this->head_ + 1U) % N);
      this->dropped_++;
      clean = false;
    } else {
      slot = static_cast<uint8_t>((this->head_ + this->count_) % N);
      this->count_++;
    }
    this->slots_[slot] = item;
    return clean;
  }

  const T *peek() const { return (this->count_ == 0) ? nullptr : &this->slots_[this->head_]; }

  void pop() {
    if (this->count_ == 0)
      return;
    this->head_ = static_cast<uint8_t>((this->head_ + 1U) % N);
    this->count_--;
  }

  void clear() {
    this->head_ = 0;
    this->count_ = 0;
  }

  uint8_t size() const { return this->count_; }
  bool empty() const { return this->count_ == 0; }
  uint32_t dropped_count() const { return this->dropped_; }

 private:
  T slots_[N]{};
  uint8_t head_{0};
  uint8_t count_{0};
  uint32_t dropped_{0};
};
#endif

/// Transmits pre-encrypted SIG BLE Mesh Network PDUs as raw `AD Type 0x2A`
/// (Mesh Message) non-connectable BLE advertisements (`ADV_NONCONN_IND`) on ESP32
/// using an event-driven Bluedroid GAP state machine so back-to-back multi-PDU bursts
/// never collide and `loop()` never performs heap allocation.
class XiaomiMeshAdvComponent : public Component
#if defined(USE_ESP32) && defined(CONFIG_BT_BLUEDROID_ENABLED) && !defined(USE_XIAOMI_MESH_ADV_STATIC_GAP_CB)
    ,
                               public esp32_ble::GAPEventHandler
#endif
{
 public:
  void setup() override;
  void loop() override;
  void dump_config() override;
  void on_shutdown() override;
  float get_setup_priority() const override { return setup_priority::AFTER_BLUETOOTH; }

  void set_tx_duration_ms(uint16_t ms) {
    this->tx_duration_ms_ = (ms < 20) ? 20 : (ms > 500 ? 500 : ms);
  }
  void set_repeat_count(uint8_t repeats) {
    this->repeat_count_ = (repeats < 1) ? 1 : (repeats > 5 ? 5 : repeats);
  }

  /// Decode one hex PDU or whitespace/comma/semicolon-separated batch and enqueue AD Type 0x2A bursts.
  bool send_mesh_pdu_hex(const char *pdu_hex, size_t len, uint16_t duration_ms = 0, uint8_t repeats = 0);
#ifdef XIAOMI_MESH_ADV_HAS_STRING_REF
  bool send_mesh_pdu_hex(StringRef pdu_hex) { return this->send_mesh_pdu_hex(pdu_hex.c_str(), pdu_hex.size(), 0, 0); }
  bool send_mesh_pdu_hex(StringRef pdu_hex, uint16_t duration_ms, uint8_t repeats) {
    return this->send_mesh_pdu_hex(pdu_hex.c_str(), pdu_hex.size(), duration_ms, repeats);
  }
#endif
  bool send_mesh_pdu_hex(const std::string &pdu_hex) {
    return this->send_mesh_pdu_hex(pdu_hex.data(), pdu_hex.size(), 0, 0);
  }
  bool send_mesh_pdu_hex(const std::string &pdu_hex, uint16_t duration_ms, uint8_t repeats) {
    return this->send_mesh_pdu_hex(pdu_hex.data(), pdu_hex.size(), duration_ms, repeats);
  }

#if defined(USE_ESP32) && defined(CONFIG_BT_BLUEDROID_ENABLED)
#if defined(USE_XIAOMI_MESH_ADV_STATIC_GAP_CB)
  void gap_event_handler(esp_gap_ble_cb_event_t event, esp_ble_gap_cb_param_t *param);
#else
  void gap_event_handler(esp_gap_ble_cb_event_t event, esp_ble_gap_cb_param_t *param) override;
#endif
#endif

 protected:
  static constexpr uint8_t MAX_QUEUE_LEN = 16;
  static constexpr size_t MAX_MESH_PDU_LEN = 29;  // 31-byte BLE ADV cap minus [len][0x2A]

  bool enqueue_pdu_(const uint8_t *data, size_t len, uint16_t duration_ms = 0);
  void clear_queue_() {
#ifdef USE_XIAOMI_MESH_ADV_RUST_FFI
    xm_adv_init(&this->rust_ctx_, this->tx_duration_ms_);
#else
    this->queue_.clear();
#endif
    this->config_retry_count_ = 0;
  }
  void reset_idle_state_();
  bool start_next_tx_();
  void stop_current_tx_();

  uint16_t tx_duration_ms_{120};
  uint16_t active_duration_ms_{120};
  uint8_t repeat_count_{1};
  AdvTxState state_{AdvTxState::IDLE};
  uint8_t config_retry_count_{0};
  uint32_t state_deadline_ms_{0};
#ifdef USE_XIAOMI_MESH_ADV_RUST_FFI
  XmAdvContext rust_ctx_{};
#else
  StaticRingQueue<AdvFrame, MAX_QUEUE_LEN> queue_{};
#endif
};

}  // namespace xiaomi_mesh_adv
}  // namespace esphome
'''
_EMBEDDED_CPP = r'''#include "xiaomi_mesh_adv.h"
#include <algorithm>
#include <cinttypes>
#include <cstring>
#include "esphome/core/hal.h"
#include "esphome/core/log.h"

namespace esphome {
namespace xiaomi_mesh_adv {

static const char *const TAG = "xiaomi_mesh_adv";
#if defined(USE_ESP32) && defined(CONFIG_BT_BLUEDROID_ENABLED)
static constexpr uint32_t GAP_OP_WATCHDOG_MS = 300;

static constexpr esp_ble_adv_params_t make_adv_params() {
  esp_ble_adv_params_t params{};
  params.adv_int_min = 0x0020;  // 20 ms
  params.adv_int_max = 0x0020;  // 20 ms
  params.adv_type = ADV_TYPE_NONCONN_IND;
  params.own_addr_type = BLE_ADDR_TYPE_PUBLIC;
  params.channel_map = ADV_CHNL_ALL;
  params.adv_filter_policy = ADV_FILTER_ALLOW_SCAN_ANY_CON_ANY;
  return params;
}

static constexpr esp_ble_adv_params_t ADV_PARAMS = make_adv_params();
#endif

static int hex_nibble(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
  if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
  return -1;
}

static bool is_pdu_sep(char c) {
  return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == ',' || c == ';';
}

void XiaomiMeshAdvComponent::setup() {
#ifdef USE_XIAOMI_MESH_ADV_RUST_FFI
  xm_adv_init(&this->rust_ctx_, this->tx_duration_ms_);
#endif
#if defined(USE_ESP32) && defined(CONFIG_BT_BLUEDROID_ENABLED)
#if !defined(USE_XIAOMI_MESH_ADV_STATIC_GAP_CB)
  esp32_ble::global_ble->register_gap_event_handler(this);
#endif
#else
  ESP_LOGE(TAG, "CONFIG_BT_BLUEDROID_ENABLED is not enabled; 0x2A Mesh ADV TX is unavailable");
#endif
  this->disable_loop();
}

void XiaomiMeshAdvComponent::reset_idle_state_() {
  this->state_ = AdvTxState::IDLE;
#ifdef USE_XIAOMI_MESH_ADV_RUST_FFI
  xm_adv_on_stopped(&this->rust_ctx_, millis(), nullptr);
#endif
}

void XiaomiMeshAdvComponent::on_shutdown() {
#if defined(USE_ESP32) && defined(CONFIG_BT_BLUEDROID_ENABLED)
  if (this->state_ == AdvTxState::ADVERTISING || this->state_ == AdvTxState::STARTING) {
    esp_ble_gap_stop_advertising();
  }
#endif
  this->state_ = AdvTxState::IDLE;
  this->clear_queue_();
  this->disable_loop();
}

void XiaomiMeshAdvComponent::dump_config() {
  ESP_LOGCONFIG(TAG, "Xiaomi Mesh ADV-Bearer TX (AD Type 0x2A Mesh Message):");
  ESP_LOGCONFIG(TAG, "  Burst duration: %" PRIu32 " ms", static_cast<uint32_t>(this->tx_duration_ms_));
  ESP_LOGCONFIG(TAG, "  Repeat count: %u", static_cast<unsigned>(this->repeat_count_));
  ESP_LOGCONFIG(TAG, "  Queue capacity: %u frames (zero-heap ring)", static_cast<unsigned>(MAX_QUEUE_LEN));
}

bool XiaomiMeshAdvComponent::enqueue_pdu_(const uint8_t *data, size_t len, uint16_t duration_ms) {
#ifdef USE_XIAOMI_MESH_ADV_RUST_FFI
  if (!xm_adv_validate_pdu(data, len)) {
    ESP_LOGW(TAG, "Mesh PDU length out of bounds: %u", static_cast<unsigned>(len));
    return false;
  }
  if (!xm_adv_enqueue(&this->rust_ctx_, data, len, duration_ms, 1)) {
    ESP_LOGW(TAG, "Mesh ADV TX queue full (%u), overwriting oldest PDU", static_cast<unsigned>(MAX_QUEUE_LEN));
    this->config_retry_count_ = 0;
  }
#else
  if (data == nullptr || len < 14 || len > MAX_MESH_PDU_LEN) {
    ESP_LOGW(TAG, "Mesh PDU length out of bounds: %u", static_cast<unsigned>(len));
    return false;
  }
  AdvFrame frame{};
  std::memcpy(frame.data, data, len);
  frame.len = static_cast<uint8_t>(len);
  frame.duration_ms = duration_ms;
  if (!this->queue_.push_overwrite(frame)) {
    ESP_LOGW(TAG, "Mesh ADV TX queue full (%u), overwriting oldest PDU", static_cast<unsigned>(MAX_QUEUE_LEN));
    this->config_retry_count_ = 0;
  }
#endif
  this->enable_loop();
  return true;
}

bool XiaomiMeshAdvComponent::send_mesh_pdu_hex(const char *pdu_hex, size_t n, uint16_t duration_ms, uint8_t repeats) {
  if (pdu_hex == nullptr) {
    ESP_LOGW(TAG, "Null Mesh PDU hex input");
    return false;
  }
  uint8_t decoded_data[MAX_QUEUE_LEN][MAX_MESH_PDU_LEN]{};
  uint8_t decoded_len[MAX_QUEUE_LEN]{};
  size_t pos = 0;
  size_t token_count = 0;
  bool truncated_tokens = false;
  while (pos < n) {
    while (pos < n && is_pdu_sep(pdu_hex[pos]))
      pos++;
    if (pos >= n)
      break;
    const size_t start = pos;
    while (pos < n && !is_pdu_sep(pdu_hex[pos])) {
      if (hex_nibble(pdu_hex[pos]) < 0) {
        ESP_LOGW(TAG, "Invalid hex character in Mesh PDU");
        return false;
      }
      pos++;
    }
    const size_t tok_len = pos - start;
    if (tok_len < 28 || (tok_len % 2) != 0 || tok_len > MAX_MESH_PDU_LEN * 2) {
      ESP_LOGW(TAG, "Invalid Mesh PDU hex length: %u", static_cast<unsigned>(tok_len));
      return false;
    }
    if (token_count >= MAX_QUEUE_LEN) {
      truncated_tokens = true;
      continue;
    }
    const size_t raw_len = tok_len / 2;
    for (size_t i = 0; i < raw_len; i++) {
      const int hi = hex_nibble(pdu_hex[start + i * 2]);
      const int lo = hex_nibble(pdu_hex[start + i * 2 + 1]);
      decoded_data[token_count][i] = static_cast<uint8_t>((hi << 4) | lo);
    }
    decoded_len[token_count] = static_cast<uint8_t>(raw_len);
    token_count++;
  }
  if (truncated_tokens) {
    ESP_LOGW(TAG, "Batch exceeded %u PDUs; truncated extra tokens", static_cast<unsigned>(MAX_QUEUE_LEN));
  }
  if (token_count == 0) {
    ESP_LOGW(TAG, "Empty Mesh PDU hex input");
    return false;
  }

  const uint16_t eff_duration =
      (duration_ms == 0) ? 0 : (duration_ms < 20 ? 20 : (duration_ms > 500 ? 500 : duration_ms));
  uint8_t eff_repeats = (repeats == 0) ? this->repeat_count_ : (repeats > 5 ? 5 : repeats);
  const size_t max_reps = std::max<size_t>(1, MAX_QUEUE_LEN / token_count);
  if (eff_repeats > max_reps) {
    eff_repeats = static_cast<uint8_t>(max_reps);
    ESP_LOGW(TAG, "Capped repeats to %u so batch fits %u-slot queue", static_cast<unsigned>(eff_repeats),
             static_cast<unsigned>(MAX_QUEUE_LEN));
  }

  for (uint8_t rep = 0; rep < eff_repeats; rep++) {
    for (size_t idx = 0; idx < token_count; idx++) {
      if (!this->enqueue_pdu_(decoded_data[idx], decoded_len[idx], eff_duration)) {
        return false;
      }
    }
  }
#if defined(USE_ESP32) && defined(CONFIG_BT_BLUEDROID_ENABLED)
#ifdef USE_XIAOMI_MESH_ADV_RUST_FFI
  if (this->state_ == AdvTxState::IDLE && xm_adv_queue_len(&this->rust_ctx_) > 0) {
#else
  if (this->state_ == AdvTxState::IDLE && !this->queue_.empty()) {
#endif
    this->start_next_tx_();
  }
  return true;
#else
  return this->start_next_tx_();
#endif
}

#if defined(USE_ESP32) && defined(CONFIG_BT_BLUEDROID_ENABLED)
void XiaomiMeshAdvComponent::gap_event_handler(esp_gap_ble_cb_event_t event, esp_ble_gap_cb_param_t *param) {
  switch (event) {
    case ESP_GAP_BLE_ADV_DATA_RAW_SET_COMPLETE_EVT: {
      if (this->state_ != AdvTxState::CONFIGURING_DATA)
        return;
      if (param != nullptr && param->adv_data_raw_cmpl.status != ESP_BT_STATUS_SUCCESS) {
        ESP_LOGW(TAG, "GAP raw adv data set failed: status=%d", static_cast<int>(param->adv_data_raw_cmpl.status));
        this->reset_idle_state_();
        return;
      }
      esp_err_t err = esp_ble_gap_start_advertising(const_cast<esp_ble_adv_params_t *>(&ADV_PARAMS));
      if (err != ESP_OK) {
        ESP_LOGW(TAG, "esp_ble_gap_start_advertising failed: %d", static_cast<int>(err));
        this->reset_idle_state_();
        return;
      }
      this->state_ = AdvTxState::STARTING;
      this->state_deadline_ms_ = millis() + GAP_OP_WATCHDOG_MS;
      break;
    }
    case ESP_GAP_BLE_ADV_START_COMPLETE_EVT: {
      if (this->state_ != AdvTxState::STARTING) {
        if (this->state_ != AdvTxState::STOPPING && param != nullptr &&
            param->adv_start_cmpl.status == ESP_BT_STATUS_SUCCESS) {
          esp_ble_gap_stop_advertising();
        }
        return;
      }
      if (param != nullptr && param->adv_start_cmpl.status != ESP_BT_STATUS_SUCCESS) {
        ESP_LOGW(TAG, "GAP adv start failed: status=%d", static_cast<int>(param->adv_start_cmpl.status));
        this->reset_idle_state_();
        return;
      }
      const uint32_t now = millis();
#ifdef USE_XIAOMI_MESH_ADV_RUST_FFI
      xm_adv_on_started(&this->rust_ctx_, now);
#endif
      this->state_ = AdvTxState::ADVERTISING;
      this->state_deadline_ms_ = now + this->active_duration_ms_;
      break;
    }
    case ESP_GAP_BLE_ADV_STOP_COMPLETE_EVT: {
      if (this->state_ != AdvTxState::STOPPING)
        return;
      if (param != nullptr && param->adv_stop_cmpl.status != ESP_BT_STATUS_SUCCESS) {
        ESP_LOGW(TAG, "GAP adv stop completed with status=%d", static_cast<int>(param->adv_stop_cmpl.status));
      }
      this->reset_idle_state_();
#ifdef USE_XIAOMI_MESH_ADV_RUST_FFI
      if (xm_adv_queue_len(&this->rust_ctx_) > 0) {
#else
      if (!this->queue_.empty()) {
#endif
        this->start_next_tx_();
      }
      break;
    }
    default:
      break;
  }
}
#endif

void XiaomiMeshAdvComponent::loop() {
#if defined(USE_ESP32) && defined(CONFIG_BT_BLUEDROID_ENABLED)
  if (this->state_ != AdvTxState::IDLE &&
      (esp32_ble::global_ble == nullptr || !esp32_ble::global_ble->is_active())) {
    this->reset_idle_state_();
    return;
  }
#endif
  const uint32_t now = millis();
  switch (this->state_) {
    case AdvTxState::ADVERTISING:
      if (static_cast<int32_t>(now - this->state_deadline_ms_) >= 0) {
        this->stop_current_tx_();
      }
      return;
    case AdvTxState::STARTING:
      if (static_cast<int32_t>(now - this->state_deadline_ms_) >= 0) {
        ESP_LOGW(TAG, "GAP TX state STARTING watchdog timeout, transitioning to STOPPING");
        this->stop_current_tx_();
      }
      return;
    case AdvTxState::CONFIGURING_DATA:
      if (static_cast<int32_t>(now - this->state_deadline_ms_) >= 0) {
        ESP_LOGW(TAG, "GAP TX state CONFIGURING_DATA watchdog timeout, resetting to IDLE");
        this->reset_idle_state_();
      }
      return;
    case AdvTxState::STOPPING:
      if (static_cast<int32_t>(now - this->state_deadline_ms_) >= 0) {
        ESP_LOGW(TAG, "GAP TX state STOPPING watchdog timeout, resetting to IDLE");
        this->reset_idle_state_();
      }
      return;
    case AdvTxState::IDLE:
#ifdef USE_XIAOMI_MESH_ADV_RUST_FFI
      if (xm_adv_queue_len(&this->rust_ctx_) > 0) {
#else
      if (!this->queue_.empty()) {
#endif
        this->start_next_tx_();
      } else {
        this->disable_loop();
      }
      return;
  }
}

bool XiaomiMeshAdvComponent::start_next_tx_() {
#if defined(USE_ESP32) && defined(CONFIG_BT_BLUEDROID_ENABLED)
  if (esp32_ble::global_ble == nullptr || !esp32_ble::global_ble->is_active()) {
    return false;
  }
#ifdef USE_XIAOMI_MESH_ADV_RUST_FFI
  XmAdvTickOut tick_out{};
  if (xm_adv_tick(&this->rust_ctx_, millis(), &tick_out) != 1 || tick_out.adv_len == 0) {
    return false;
  }
  const uint16_t eff_duration_ms = tick_out.duration_ms;
  this->active_duration_ms_ = eff_duration_ms;
  this->state_ = AdvTxState::CONFIGURING_DATA;
  this->state_deadline_ms_ = millis() + GAP_OP_WATCHDOG_MS;
  esp_err_t err = esp_ble_gap_config_adv_data_raw(tick_out.adv_raw, tick_out.adv_len);
  if (err != ESP_OK) {
    this->reset_idle_state_();
    ESP_LOGW(TAG, "esp_ble_gap_config_adv_data_raw failed (%d)", static_cast<int>(err));
    return false;
  }
  return true;
#else
  const AdvFrame *entry = this->queue_.peek();
  if (entry == nullptr) {
    return false;
  }

  uint8_t adv_raw[31];
  adv_raw[0] = static_cast<uint8_t>(1 + entry->len);
  adv_raw[1] = 0x2A;
  std::memcpy(&adv_raw[2], entry->data, entry->len);
  const uint32_t adv_len = static_cast<uint32_t>(2 + entry->len);
  const uint16_t eff_duration_ms = (entry->duration_ms > 0) ? entry->duration_ms : this->tx_duration_ms_;

  this->active_duration_ms_ = eff_duration_ms;
  this->state_ = AdvTxState::CONFIGURING_DATA;
  this->state_deadline_ms_ = millis() + GAP_OP_WATCHDOG_MS;
  esp_err_t err = esp_ble_gap_config_adv_data_raw(adv_raw, adv_len);
  if (err != ESP_OK) {
    this->state_ = AdvTxState::IDLE;
    if (this->config_retry_count_ < 1) {
      this->config_retry_count_++;
      this->enable_loop();
      ESP_LOGW(TAG, "esp_ble_gap_config_adv_data_raw failed (%d), retrying once", static_cast<int>(err));
    } else {
      this->config_retry_count_ = 0;
      this->queue_.pop();
      ESP_LOGW(TAG, "esp_ble_gap_config_adv_data_raw failed after retry (%d), dropping PDU", static_cast<int>(err));
    }
    return false;
  }

  this->queue_.pop();
  this->config_retry_count_ = 0;

  ESP_LOGD(TAG, "Queued 0x2A Mesh Message PDU (%u bytes, %" PRIu32 " ms)", static_cast<unsigned>(entry->len),
           static_cast<uint32_t>(eff_duration_ms));
  return true;
#endif
#else
  ESP_LOGE(TAG, "Cannot transmit 0x2A Mesh PDU: CONFIG_BT_BLUEDROID_ENABLED is not enabled");
  this->clear_queue_();
  this->disable_loop();
  return false;
#endif
}

void XiaomiMeshAdvComponent::stop_current_tx_() {
#if defined(USE_ESP32) && defined(CONFIG_BT_BLUEDROID_ENABLED)
  this->state_ = AdvTxState::STOPPING;
  this->state_deadline_ms_ = millis() + GAP_OP_WATCHDOG_MS;
  esp_err_t err = esp_ble_gap_stop_advertising();
  if (err != ESP_OK) {
    ESP_LOGW(TAG, "esp_ble_gap_stop_advertising failed: %d", static_cast<int>(err));
    this->reset_idle_state_();
  }
#else
  this->reset_idle_state_();
#endif
}

}  // namespace xiaomi_mesh_adv
}  // namespace esphome
'''
_EMBEDDED_COMPONENT_FILES: dict[str, str] = {
    "__init__.py": _EMBEDDED_INIT_PY,
    "xiaomi_mesh_adv.h": _EMBEDDED_HEADER_H,
    "xiaomi_mesh_adv.cpp": _EMBEDDED_CPP,
}


def generate_noise_psk() -> str:
    """Generate a random 32-byte base64 Noise encryption key for ESPHome `api.encryption.key`."""
    return base64.b64encode(secrets.token_bytes(32)).decode("ascii")


def _sanitize_node_name(raw: str) -> str:
    cleaned = _NODE_NAME_RE.sub("-", (raw or "").strip().lower()).strip("-")
    if not cleaned:
        return "xiaomi-mesh-adv-proxy"
    return cleaned[:31].rstrip("-") or "xiaomi-mesh-adv-proxy"


def _yaml_scalar(value: str, *, escape_esphome_dollar: bool = False) -> str:
    """Format a safe single-line double-quoted YAML scalar."""
    out: list[str] = ['"']
    for ch in value:
        code = ord(ch)
        if ch == "\\":
            out.append("\\\\")
        elif ch == '"':
            out.append('\\"')
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif code < 0x20 or code == 0x7F:
            out.append(f"\\x{code:02x}")
        elif escape_esphome_dollar and ch == "$":
            out.append("$$")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _yaml_secret_or_scalar(value: str, default_secret: str) -> str:
    stripped = (value or "").strip()
    if not stripped:
        return default_secret
    if _SECRET_REF_RE.fullmatch(stripped):
        return stripped
    return _yaml_scalar(stripped, escape_esphome_dollar=True)


def _safe_int(value: Any, default: int, lo: int, hi: int) -> int:
    if isinstance(value, bool) or value is None:
        return default
    if isinstance(value, str):
        stripped = value.strip()
        if not stripped:
            return default
        value = stripped
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        return default
    return max(lo, min(hi, parsed))


def _load_component_files() -> dict[str, str]:
    repo_comp = Path(__file__).resolve().parent.parent / "esphome" / "components" / "xiaomi_mesh_adv"
    if repo_comp.is_dir():
        loaded: dict[str, str] = {}
        for fname in _EMBEDDED_COMPONENT_FILES:
            fpath = repo_comp / fname
            if fpath.is_file():
                loaded[fname] = fpath.read_text(encoding="utf-8")
        if len(loaded) == len(_EMBEDDED_COMPONENT_FILES):
            return loaded
    return dict(_EMBEDDED_COMPONENT_FILES)


def generate_esphome_adv_yaml(
    *,
    board_profile: str = "esp32dev",
    node_name: str = "xiaomi-mesh-adv-proxy",
    friendly_name: str = "Xiaomi Mesh ADV Proxy",
    mode: str = "full",
    source_mode: str = "github",
    api_syntax: str = "actions",
    wifi_ssid: str = "",
    wifi_password: str = "",
    api_key: str = "",
    ota_password: str = "",
    tx_duration_ms: int = 120,
    repeat_count: int = 1,
    active_scan: bool = True,
) -> dict[str, Any]:
    """Build ESPHome YAML (full node config or minimal snippet) with Noise key generation."""
    prof = BOARD_PROFILES.get(board_profile, BOARD_PROFILES["esp32dev"])
    safe_name = _sanitize_node_name(node_name)
    safe_friendly = (friendly_name or "").strip() or "Xiaomi Mesh ADV Proxy"
    eff_mode = "snippet" if str(mode).strip().lower() == "snippet" else "full"
    eff_source = "offline_local" if str(source_mode).strip().lower() in ("offline_local", "local", "offline") else "github"
    eff_syntax = "services" if str(api_syntax).strip().lower() == "services" else "actions"
    dur = _safe_int(tx_duration_ms, 120, 20, 500)
    reps = _safe_int(repeat_count, 1, 1, 5)

    resolved_key = (api_key or "").strip()
    if resolved_key and not _B64_32_RE.fullmatch(resolved_key) and not _SECRET_REF_RE.fullmatch(resolved_key):
        resolved_key = ""
    if eff_mode == "full" and not resolved_key:
        resolved_key = generate_noise_psk()

    if eff_source == "offline_local":
        ext_block = (
            "external_components:\n"
            "  - source:\n"
            "      type: local\n"
            "      path: my_components\n"
            "    components: [xiaomi_mesh_adv]\n"
        )
    else:
        ext_block = (
            "external_components:\n"
            "  - source: github://elvin-li/esphome-xiaomi-mesh@main\n"
            "    components: [xiaomi_mesh_adv]\n"
        )

    if eff_syntax == "services":
        api_block = (
            "  # 经典格式 (api.services)，适用于较早版本的 ESPHome 编译环境\n"
            "  services:\n"
            "    - service: send_mesh_pdu\n"
            "      variables:\n"
            "        pdu_hex: string\n"
            "      then:\n"
            "        - lambda: |-\n"
            "            id(xiaomi_mesh_adv_tx).send_mesh_pdu_hex(pdu_hex);\n"
        )
    else:
        api_block = (
            "  # ESPHome 2025/2026 标准 actions 写法\n"
            "  actions:\n"
            "    - action: send_mesh_pdu\n"
            "      variables:\n"
            "        pdu_hex: string\n"
            "      then:\n"
            "        - lambda: |-\n"
            "            id(xiaomi_mesh_adv_tx).send_mesh_pdu_hex(pdu_hex);\n"
        )

    adv_block = (
        "xiaomi_mesh_adv:\n"
        "  id: xiaomi_mesh_adv_tx\n"
        f"  tx_duration_ms: {dur}\n"
        f"  repeat_count: {reps}\n"
    )

    if eff_mode == "snippet":
        yaml_text = (
            "# 将以下片段合并到现有 ESP32 YAML（确保 esp32.framework.type 为 esp-idf）\n"
            "esp32:\n"
            f"  board: {prof.board}\n"
            "  framework:\n"
            "    type: esp-idf\n\n"
            "api:\n"
            f"{api_block}\n"
            f"{ext_block}\n"
            "esp32_ble_tracker:\n"
            "  scan_parameters:\n"
            f"    active: {'true' if active_scan else 'false'}\n"
            "    interval: 320ms\n"
            "    window: 160ms\n\n"
            "bluetooth_proxy:\n"
            "  active: true\n\n"
            f"{adv_block}"
        )
    else:
        if prof.network == "ethernet" and prof.ethernet_block:
            net_block = prof.ethernet_block
        else:
            ssid_val = _yaml_secret_or_scalar(wifi_ssid, "!secret wifi_ssid")
            pwd_val = _yaml_secret_or_scalar(wifi_password, "!secret wifi_password")
            net_block = f"wifi:\n  ssid: {ssid_val}\n  password: {pwd_val}\n"
        key_val = resolved_key if _SECRET_REF_RE.fullmatch(resolved_key) else _yaml_scalar(resolved_key)
        ota_val = _yaml_secret_or_scalar(ota_password, "!secret ota_password")

        yaml_text = (
            "# ESPHome Xiaomi BLE Mesh 发射代理固件（支持 0x2A 广播直发与标准 bluetooth_proxy）\n"
            "substitutions:\n"
            f"  name: {safe_name}\n"
            f"  friendly_name: {_yaml_scalar(safe_friendly, escape_esphome_dollar=True)}\n\n"
            "esphome:\n"
            "  name: ${name}\n"
            "  friendly_name: ${friendly_name}\n\n"
            "esp32:\n"
            f"  board: {prof.board}\n"
            "  framework:\n"
            "    type: esp-idf\n\n"
            f"{net_block}\n"
            "logger:\n\n"
            "api:\n"
            "  encryption:\n"
            f"    key: {key_val}\n"
            f"{api_block}\n"
            "ota:\n"
            "  - platform: esphome\n"
            f"    password: {ota_val}\n\n"
            f"{ext_block}\n"
            "esp32_ble_tracker:\n"
            "  scan_parameters:\n"
            f"    active: {'true' if active_scan else 'false'}\n"
            "    interval: 320ms\n"
            "    window: 160ms\n\n"
            "bluetooth_proxy:\n"
            "  active: true\n\n"
            f"{adv_block}"
        )

    return {
        "ok": True,
        "node_name": safe_name,
        "board_profile": prof.key,
        "board": prof.board,
        "variant": prof.variant,
        "network": prof.network,
        "mode": eff_mode,
        "source_mode": eff_source,
        "api_syntax": eff_syntax,
        "api_key": resolved_key,
        "yaml": yaml_text,
    }


def build_offline_component_zip(
    *,
    yaml_content: str = "",
    node_name: str = "xiaomi-mesh-adv-proxy",
) -> bytes:
    """Build an in-memory offline ZIP containing `my_components/xiaomi_mesh_adv/` and README."""
    comp_files = _load_component_files()
    safe_name = _sanitize_node_name(node_name)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        for fname, content in comp_files.items():
            zf.writestr(f"my_components/xiaomi_mesh_adv/{fname}", content)
        readme = (
            "ESPHome 离线组件部署说明 (xiaomi_mesh_adv)\n"
            "====================================\n\n"
            "1. 将压缩包内的 `my_components/` 目录上传到 ESPHome 配置根目录（例如 `/config/esphome/my_components/`）。\n"
            "2. 在节点 YAML 中配置本地组件源：\n\n"
            "   external_components:\n"
            "     - source:\n"
            "         type: local\n"
            "         path: my_components\n"
            "       components: [xiaomi_mesh_adv]\n\n"
            "3. 保存后点击 Install 编译烧录（framework.type 必须为 esp-idf）。\n"
        )
        zf.writestr("README.txt", readme)
        if yaml_content.strip():
            zf.writestr(f"{safe_name}.yaml", yaml_content)
    return buf.getvalue()


def generate_docker_proxy_compose(
    *,
    proxy_name: str = "N1-BLE-Proxy",
    adapter: str = "hci0",
    port: int = 6053,
    psk: str = "",
    tx_duration_ms: int = 120,
    image: str = "ghcr.io/elvin-li/esphome-xiaomi-mesh:ble",
) -> dict[str, Any]:
    """Generate a ready-to-run `docker-compose.proxy.yml` snippet for Linux/N1 hosts."""
    safe_port = _safe_int(port, 6053, 1, 65535)
    safe_tx = _safe_int(tx_duration_ms, 120, 20, 500)
    raw_psk = (psk or "").strip()
    if raw_psk and not _B64_32_RE.fullmatch(raw_psk):
        eff_psk = generate_noise_psk()
    else:
        eff_psk = raw_psk or generate_noise_psk()
    safe_adapter = (adapter or "hci0").strip() or "hci0"
    safe_name = (proxy_name or "Linux-BLE-Proxy").strip() or "Linux-BLE-Proxy"
    slug_name = _NODE_NAME_RE.sub("-", safe_name.lower()).strip("-")[:32].rstrip("-")
    container_name = (
        f"xiaomi-mesh-ble-proxy-{slug_name}"
        if slug_name and slug_name not in ("linux-ble-proxy", "n1-ble-proxy", "ble-proxy", "xiaomi-mesh-ble-proxy")
        else "xiaomi-mesh-ble-proxy"
    )
    eff_image = (image or "ghcr.io/elvin-li/esphome-xiaomi-mesh:ble").strip() or "ghcr.io/elvin-li/esphome-xiaomi-mesh:ble"
    if not _SAFE_IMAGE_RE.fullmatch(eff_image):
        eff_image = "ghcr.io/elvin-li/esphome-xiaomi-mesh:ble"

    compose_yaml = (
        "services:\n"
        "  xiaomi-mesh-ble-proxy:\n"
        f"    image: {eff_image}\n"
        f"    container_name: {container_name}\n"
        "    restart: unless-stopped\n"
        "    network_mode: host\n"
        "    cap_add:\n"
        "      - NET_RAW\n"
        "      - NET_ADMIN\n"
        "    volumes:\n"
        "      - /run/dbus:/run/dbus:ro\n"
        "    environment:\n"
        "      EXM_MODE: proxy\n"
        f"      EXM_PROXY_HOST: 0.0.0.0\n"
        f"      EXM_PROXY_PORT: \"{safe_port}\"\n"
        f"      EXM_PROXY_NAME: {_yaml_scalar(safe_name, escape_esphome_dollar=True)}\n"
        f"      EXM_PROXY_PSK: {_yaml_scalar(eff_psk, escape_esphome_dollar=True)}\n"
        f"      EXM_BLE_ADAPTER: {_yaml_scalar(safe_adapter, escape_esphome_dollar=True)}\n"
        f"      EXM_PROXY_TX_MS: \"{safe_tx}\"\n"
        "      EXM_PROXY_MDNS: \"true\"\n"
    )
    return {
        "ok": True,
        "proxy_name": safe_name,
        "port": safe_port,
        "psk": eff_psk,
        "adapter": safe_adapter,
        "tx_duration_ms": safe_tx,
        "yaml": compose_yaml,
    }

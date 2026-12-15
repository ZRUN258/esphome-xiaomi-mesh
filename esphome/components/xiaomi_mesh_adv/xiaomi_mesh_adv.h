#pragma once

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

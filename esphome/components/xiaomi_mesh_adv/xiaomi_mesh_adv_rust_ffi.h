#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
  uint64_t _opaque[104];
} XmAdvContext;

typedef struct {
  uint8_t action;       // 0=Noop, 1=StartAdv, 2=StopAdv, 3=ResetIdle
  uint8_t adv_len;
  uint16_t duration_ms;
  uint8_t adv_raw[31];
} XmAdvTickOut;

bool xm_adv_validate_pdu(const uint8_t *pdu_ptr, size_t pdu_len);
uint8_t xm_adv_build_ltv(const uint8_t *pdu_ptr, size_t pdu_len, uint8_t *out_adv31);
void xm_adv_init(XmAdvContext *ctx, uint16_t default_duration_ms);
bool xm_adv_enqueue(XmAdvContext *ctx, const uint8_t *pdu_ptr, size_t pdu_len, uint16_t duration_ms, uint8_t repeat);
uint8_t xm_adv_tick(XmAdvContext *ctx, uint32_t now_ms, XmAdvTickOut *out);
void xm_adv_on_started(XmAdvContext *ctx, uint32_t now_ms);
uint8_t xm_adv_on_stopped(XmAdvContext *ctx, uint32_t now_ms, XmAdvTickOut *out);
uint16_t xm_adv_queue_len(const XmAdvContext *ctx);
uint32_t xm_adv_dropped_count(const XmAdvContext *ctx);

#ifdef __cplusplus
}
#endif

//! `#![no_std]` C ABI exports for ESP32 (`libxiaomi_mesh_esp.a`).

#![cfg_attr(not(any(test, feature = "std")), no_std)]

use core::ptr;
use core::slice;
use mesh_nostd::{
    encode_mesh_adv_ltv, validate_mesh_pdu, AdvFrame, SchedulerActionKind, TxBurstScheduler,
    DEFAULT_QUEUE_CAP, MAX_BLE_ADV_LEN, MAX_MESH_PDU_LEN, MIN_MESH_PDU_LEN,
};

#[repr(C)]
pub struct XmAdvContext {
    _opaque: [u64; 104], // Reserve fixed inline storage (> sizeof(TxBurstScheduler<16>))
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct XmAdvTickOut {
    pub action: u8,
    pub adv_len: u8,
    pub duration_ms: u16,
    pub adv_raw: [u8; MAX_BLE_ADV_LEN],
}

const _: () = assert!(
    core::mem::size_of::<TxBurstScheduler<DEFAULT_QUEUE_CAP>>() <= core::mem::size_of::<XmAdvContext>()
);
const _: () = assert!(
    core::mem::align_of::<TxBurstScheduler<DEFAULT_QUEUE_CAP>>() <= core::mem::align_of::<XmAdvContext>()
);

#[inline]
unsafe fn sched_mut<'a>(ctx: *mut XmAdvContext) -> Option<&'a mut TxBurstScheduler<DEFAULT_QUEUE_CAP>> {
    if ctx.is_null() {
        return None;
    }
    Some(&mut *(ctx as *mut TxBurstScheduler<DEFAULT_QUEUE_CAP>))
}

#[inline]
unsafe fn sched_ref<'a>(ctx: *const XmAdvContext) -> Option<&'a TxBurstScheduler<DEFAULT_QUEUE_CAP>> {
    if ctx.is_null() {
        return None;
    }
    Some(&*(ctx as *const TxBurstScheduler<DEFAULT_QUEUE_CAP>))
}

/// Validate a raw BLE Mesh Network PDU slice.
///
/// # Safety
/// When `pdu_ptr` is non-null and `pdu_len` lies within `MIN_MESH_PDU_LEN..=MAX_MESH_PDU_LEN`,
/// `pdu_ptr` must be valid for reads of `pdu_len` contiguous bytes.
#[no_mangle]
pub unsafe extern "C" fn xm_adv_validate_pdu(pdu_ptr: *const u8, pdu_len: usize) -> bool {
    if pdu_ptr.is_null() || !(MIN_MESH_PDU_LEN..=MAX_MESH_PDU_LEN).contains(&pdu_len) {
        return false;
    }
    let s = slice::from_raw_parts(pdu_ptr, pdu_len);
    validate_mesh_pdu(s)
}

/// Encode a BLE Mesh Network PDU into a 31-byte `0x2A` LTV BLE advertisement buffer.
///
/// # Safety
/// When non-null, `pdu_ptr` must point to `pdu_len` readable bytes and `out_adv31` must
/// point to at least `MAX_BLE_ADV_LEN` (31) writable bytes without overlapping `pdu_ptr`.
#[no_mangle]
pub unsafe extern "C" fn xm_adv_build_ltv(
    pdu_ptr: *const u8,
    pdu_len: usize,
    out_adv31: *mut u8,
) -> u8 {
    if pdu_ptr.is_null()
        || out_adv31.is_null()
        || !(MIN_MESH_PDU_LEN..=MAX_MESH_PDU_LEN).contains(&pdu_len)
    {
        return 0;
    }
    let s = slice::from_raw_parts(pdu_ptr, pdu_len);
    let mut buf = [0u8; MAX_BLE_ADV_LEN];
    let Some(total) = encode_mesh_adv_ltv(s, &mut buf) else {
        return 0;
    };
    ptr::copy_nonoverlapping(buf.as_ptr(), out_adv31, total as usize);
    total
}

/// Initialize an opaque `XmAdvContext` storage slot in place.
///
/// # Safety
/// When non-null, `ctx` must be valid, uniquely borrowed, and 8-byte aligned for writes
/// of `size_of::<XmAdvContext>()` bytes.
#[no_mangle]
pub unsafe extern "C" fn xm_adv_init(ctx: *mut XmAdvContext, default_duration_ms: u16) {
    if ctx.is_null() {
        return;
    }
    let ptr = ctx as *mut TxBurstScheduler<DEFAULT_QUEUE_CAP>;
    ptr.write(TxBurstScheduler::new(default_duration_ms.clamp(20, 500)));
}

/// Enqueue a BLE Mesh Network PDU burst into an initialized `XmAdvContext`.
///
/// # Safety
/// `ctx` must either be null or point to an initialized `XmAdvContext`, and `pdu_ptr`
/// (when non-null and within bounds) must point to `pdu_len` readable bytes.
#[no_mangle]
pub unsafe extern "C" fn xm_adv_enqueue(
    ctx: *mut XmAdvContext,
    pdu_ptr: *const u8,
    pdu_len: usize,
    duration_ms: u16,
    repeat: u8,
) -> bool {
    let Some(sched) = sched_mut(ctx) else {
        return false;
    };
    if pdu_ptr.is_null() || !(MIN_MESH_PDU_LEN..=MAX_MESH_PDU_LEN).contains(&pdu_len) {
        return false;
    }
    let s = slice::from_raw_parts(pdu_ptr, pdu_len);
    let Some(frame) = AdvFrame::new(s, duration_ms, repeat) else {
        return false;
    };
    sched.enqueue(frame)
}

/// Advance the TX burst scheduler state machine at `now_ms`.
///
/// # Safety
/// `ctx` must be null or point to an initialized `XmAdvContext`; `out` must be null
/// or point to a valid writable `XmAdvTickOut`.
#[no_mangle]
pub unsafe extern "C" fn xm_adv_tick(
    ctx: *mut XmAdvContext,
    now_ms: u32,
    out: *mut XmAdvTickOut,
) -> u8 {
    let Some(sched) = sched_mut(ctx) else {
        return SchedulerActionKind::Noop as u8;
    };
    let act = sched.tick(now_ms);
    if !out.is_null() {
        out.write(XmAdvTickOut {
            action: act.kind as u8,
            adv_len: act.adv_len,
            duration_ms: act.duration_ms,
            adv_raw: act.adv_raw,
        });
    }
    act.kind as u8
}

/// Notify the scheduler that BLE advertising has started at `now_ms`.
///
/// # Safety
/// `ctx` must be null or point to an initialized `XmAdvContext`.
#[no_mangle]
pub unsafe extern "C" fn xm_adv_on_started(ctx: *mut XmAdvContext, now_ms: u32) {
    if let Some(sched) = sched_mut(ctx) {
        sched.on_adv_started(now_ms);
    }
}

/// Notify the scheduler that BLE advertising has stopped at `now_ms`.
///
/// # Safety
/// `ctx` must be null or point to an initialized `XmAdvContext`; `out` must be null
/// or point to a valid writable `XmAdvTickOut`.
#[no_mangle]
pub unsafe extern "C" fn xm_adv_on_stopped(
    ctx: *mut XmAdvContext,
    now_ms: u32,
    out: *mut XmAdvTickOut,
) -> u8 {
    let Some(sched) = sched_mut(ctx) else {
        return SchedulerActionKind::Noop as u8;
    };
    if out.is_null() {
        sched.reset_to_idle();
        return SchedulerActionKind::Noop as u8;
    }
    let act = sched.on_adv_stopped(now_ms);
    out.write(XmAdvTickOut {
        action: act.kind as u8,
        adv_len: act.adv_len,
        duration_ms: act.duration_ms,
        adv_raw: act.adv_raw,
    });
    act.kind as u8
}

/// Return the current number of queued burst frames in `ctx`.
///
/// # Safety
/// `ctx` must be null or point to an initialized `XmAdvContext`.
#[no_mangle]
pub unsafe extern "C" fn xm_adv_queue_len(ctx: *const XmAdvContext) -> u16 {
    sched_ref(ctx).map(|s| s.queue.len() as u16).unwrap_or(0)
}

/// Return the cumulative count of dropped burst frames in `ctx`.
///
/// # Safety
/// `ctx` must be null or point to an initialized `XmAdvContext`.
#[no_mangle]
pub unsafe extern "C" fn xm_adv_dropped_count(ctx: *const XmAdvContext) -> u32 {
    sched_ref(ctx).map(|s| s.queue.dropped_count()).unwrap_or(0)
}

#[cfg(all(not(test), not(feature = "std")))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ffi_roundtrip() {
        unsafe {
            let mut ctx = XmAdvContext { _opaque: [0; 104] };
            xm_adv_init(&mut ctx, 120);
            let pdu = [0xAAu8; 16];
            assert!(xm_adv_validate_pdu(pdu.as_ptr(), pdu.len()));
            assert!(xm_adv_enqueue(&mut ctx, pdu.as_ptr(), pdu.len(), 90, 2));
            assert_eq!(xm_adv_queue_len(&ctx), 2);
            let mut tick_out = XmAdvTickOut {
                action: 0,
                adv_len: 0,
                duration_ms: 0,
                adv_raw: [0; MAX_BLE_ADV_LEN],
            };
            let act = xm_adv_tick(&mut ctx, 100, &mut tick_out);
            assert_eq!(act, SchedulerActionKind::StartAdv as u8);
            assert_eq!(tick_out.adv_len, 18);
            assert_eq!(tick_out.duration_ms, 90);
            assert_eq!(xm_adv_queue_len(&ctx), 1);
            xm_adv_on_started(&mut ctx, 102);
            let act2 = xm_adv_tick(&mut ctx, 195, &mut tick_out);
            assert_eq!(act2, SchedulerActionKind::StopAdv as u8);
            let act3 = xm_adv_on_stopped(&mut ctx, 200, &mut tick_out);
            assert_eq!(act3, SchedulerActionKind::StartAdv as u8);
            assert_eq!(xm_adv_queue_len(&ctx), 0);

            // Null-out xm_adv_on_stopped must keep phase=Idle and NOT drop queued frame
            let pdu2 = [0xBBu8; 16];
            assert!(xm_adv_enqueue(&mut ctx, pdu2.as_ptr(), pdu2.len(), 90, 1));
            assert_eq!(xm_adv_queue_len(&ctx), 1);
            let act_null = xm_adv_on_stopped(&mut ctx, 210, ptr::null_mut());
            assert_eq!(act_null, SchedulerActionKind::Noop as u8);
            assert_eq!(xm_adv_queue_len(&ctx), 1);
            let act_next = xm_adv_tick(&mut ctx, 211, &mut tick_out);
            assert_eq!(act_next, SchedulerActionKind::StartAdv as u8);
            assert_eq!(tick_out.adv_raw[2], 0xBB);
            assert_eq!(xm_adv_queue_len(&ctx), 0);

            // Bounds checks reject oversized lengths without reading out of bounds
            assert!(!xm_adv_validate_pdu(pdu.as_ptr(), usize::MAX));
            let mut adv_buf = [0u8; MAX_BLE_ADV_LEN];
            assert_eq!(xm_adv_build_ltv(pdu.as_ptr(), usize::MAX, adv_buf.as_mut_ptr()), 0);
            assert_eq!(xm_adv_build_ltv(pdu.as_ptr(), pdu.len(), adv_buf.as_mut_ptr()), 18);
            assert!(!xm_adv_enqueue(&mut ctx, pdu.as_ptr(), MAX_MESH_PDU_LEN + 1, 90, 1));
        }
    }
}

//! Lower Transport (SAR segmentation & reassembly + Segment ACK) and Upper Transport AES-CCM.

use mesh_core::crypto::{
    aes128_ccm_decrypt_with_cipher, aes128_ccm_encrypt_with_cipher, Aes128Enc, AesKeyInit,
};
use rustc_hash::FxHashMap;

const MAX_SAR_BYTES: usize = 1024;
const SAR_TIMEOUT_MS: u64 = 20_000;
const SEG_MAX_BYTES: usize = 12;

#[inline]
fn build_access_nonce(
    is_dev_key: bool,
    aszmic: u8,
    seq: u32,
    src: u16,
    dst: u16,
    iv_index: u32,
) -> [u8; 13] {
    let mut nonce = [0u8; 13];
    nonce[0] = if is_dev_key { 0x02 } else { 0x01 };
    nonce[1] = if aszmic != 0 { 0x80 } else { 0x00 };
    let seq24 = seq & 0x00FF_FFFF;
    nonce[2] = ((seq24 >> 16) & 0xFF) as u8;
    nonce[3] = ((seq24 >> 8) & 0xFF) as u8;
    nonce[4] = (seq24 & 0xFF) as u8;
    nonce[5..7].copy_from_slice(&src.to_be_bytes());
    nonce[7..9].copy_from_slice(&dst.to_be_bytes());
    nonce[9..13].copy_from_slice(&iv_index.to_be_bytes());
    nonce
}

#[allow(clippy::too_many_arguments)]
pub fn encrypt_access_payload_with_cipher(
    cipher: &Aes128Enc,
    iv_index: u32,
    seq: u32,
    src: u16,
    dst: u16,
    access_payload: &[u8],
    aszmic: u8,
    is_dev_key: bool,
) -> Vec<u8> {
    let tag_len = if aszmic != 0 { 8 } else { 4 };
    let nonce = build_access_nonce(is_dev_key, aszmic, seq, src, dst, iv_index);
    let (ct, tag) = aes128_ccm_encrypt_with_cipher(cipher, &nonce, &[], access_payload, tag_len)
        .expect("valid AES-CCM access encryption");
    let mut out = Vec::with_capacity(ct.len() + tag.len());
    out.extend_from_slice(&ct);
    out.extend_from_slice(&tag);
    out
}

pub fn encrypt_access_payload(
    key: &[u8; 16],
    iv_index: u32,
    seq: u32,
    src: u16,
    dst: u16,
    access_payload: &[u8],
    aszmic: u8,
    is_dev_key: bool,
) -> Vec<u8> {
    let cipher = Aes128Enc::new(key.into());
    encrypt_access_payload_with_cipher(&cipher, iv_index, seq, src, dst, access_payload, aszmic, is_dev_key)
}

#[allow(clippy::too_many_arguments)]
pub fn decrypt_access_payload_with_cipher(
    cipher: &Aes128Enc,
    iv_index: u32,
    seq: u32,
    src: u16,
    dst: u16,
    enc_access: &[u8],
    aszmic: u8,
    is_dev_key: bool,
) -> Option<Vec<u8>> {
    let tag_len = if aszmic != 0 { 8 } else { 4 };
    if enc_access.len() < tag_len + 1 {
        return None;
    }
    let nonce = build_access_nonce(is_dev_key, aszmic, seq, src, dst, iv_index);
    let split = enc_access.len() - tag_len;
    aes128_ccm_decrypt_with_cipher(cipher, &nonce, &[], &enc_access[..split], &enc_access[split..]).ok()
}

pub fn decrypt_access_payload(
    key: &[u8; 16],
    iv_index: u32,
    seq: u32,
    src: u16,
    dst: u16,
    enc_access: &[u8],
    aszmic: u8,
    is_dev_key: bool,
) -> Option<Vec<u8>> {
    let cipher = Aes128Enc::new(key.into());
    decrypt_access_payload_with_cipher(&cipher, iv_index, seq, src, dst, enc_access, aszmic, is_dev_key)
}

/// Segment an Upper Transport encrypted Access PDU into 1 or more Lower Transport PDUs.
/// Matches SIG Mesh Profile 3.5.2.1 (`SEG=1` when `enc_access.len() > 15`).
pub fn segment_access_pdu(
    aid: Option<u8>,
    seq_zero: u16,
    szmic: u8,
    enc_access: &[u8],
) -> Vec<Vec<u8>> {
    let akf = aid.is_some();
    let aid_bits = aid.unwrap_or(0) & 0x3F;
    if enc_access.len() <= 15 {
        let b0 = (if akf { 0x40 } else { 0x00 }) | aid_bits;
        let mut pdu = Vec::with_capacity(1 + enc_access.len());
        pdu.push(b0);
        pdu.extend_from_slice(enc_access);
        return vec![pdu];
    }

    let chunks: Vec<&[u8]> = enc_access.chunks(SEG_MAX_BYTES).collect();
    let seg_n = (chunks.len() - 1) as u8;
    let mut out = Vec::with_capacity(chunks.len());
    let sz_bit = (szmic & 0x01) as u32;
    let seq_z = (seq_zero & 0x1FFF) as u32;

    for (seg_o_idx, chunk) in chunks.iter().enumerate() {
        let seg_o = seg_o_idx as u32;
        let b0 = 0x80 | (if akf { 0x40 } else { 0x00 }) | aid_bits;
        let hdr24 = (sz_bit << 23) | (seq_z << 10) | (seg_o << 5) | (seg_n as u32);
        let h = hdr24.to_be_bytes();
        let mut pdu = Vec::with_capacity(4 + chunk.len());
        pdu.push(b0);
        pdu.extend_from_slice(&h[1..4]);
        pdu.extend_from_slice(chunk);
        out.push(pdu);
    }
    out
}

/// Build a SIG Mesh Lower Transport Segment Acknowledgment control PDU (`CTL=1`, opcode `0x00`).
pub fn build_segment_ack_pdu(obo: bool, seq_zero: u16, block_ack: u32) -> Vec<u8> {
    let hdr = 0x00u8; // SEG=0, Opcode=0x00 (Segment Acknowledgment)
    let sz_hi = ((if obo { 1u16 } else { 0u16 }) << 15) | ((seq_zero & 0x1FFF) << 2);
    let mut out = Vec::with_capacity(7);
    out.push(hdr);
    out.extend_from_slice(&sz_hi.to_be_bytes());
    out.extend_from_slice(&block_ack.to_be_bytes());
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReassembledAccess {
    pub src: u16,
    pub dst: u16,
    pub iv_index: u32,
    pub seq_auth: u32,
    pub aid: Option<u8>,
    pub szmic: u8,
    pub enc_access: Vec<u8>,
}

#[derive(Debug)]
struct SarSlot {
    dst: u16,
    iv_index: u32,
    seq_auth: u32,
    aid: Option<u8>,
    szmic: u8,
    seg_n: u8,
    created_ms: u64,
    parts: Vec<Option<Vec<u8>>>,
    received_mask: u32,
}

/// Stateful Lower Transport SAR reassembler with bitmap tracking and 20s stale expiry.
#[derive(Default)]
pub struct SarReassembler {
    sessions: FxHashMap<(u16, u16), SarSlot>,
}

impl SarReassembler {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn active_sessions(&self) -> usize {
        self.sessions.len()
    }

    pub fn evict_expired(&mut self, now_ms: u64) {
        self.sessions
            .retain(|_, s| now_ms.saturating_sub(s.created_ms) <= SAR_TIMEOUT_MS);
    }

    /// Feed a decrypted Network PDU (`ctl == false`) Lower Transport payload.
    /// Returns `(Option<ReassembledAccess>, Option<ack_pdu>)`.
    pub fn feed_transport_pdu(
        &mut self,
        src: u16,
        dst: u16,
        iv_index: u32,
        seq: u32,
        transport_pdu: &[u8],
        now_ms: u64,
    ) -> (Option<ReassembledAccess>, Option<Vec<u8>>) {
        if transport_pdu.is_empty() {
            return (None, None);
        }
        let b0 = transport_pdu[0];
        let is_seg = (b0 & 0x80) != 0;
        let akf = (b0 & 0x40) != 0;
        let aid = if akf { Some(b0 & 0x3F) } else { None };

        if !is_seg {
            let re = ReassembledAccess {
                src,
                dst,
                iv_index,
                seq_auth: seq,
                aid,
                szmic: 0,
                enc_access: transport_pdu[1..].to_vec(),
            };
            return (Some(re), None);
        }

        if transport_pdu.len() < 5 {
            return (None, None);
        }
        let hdr24 = u32::from_be_bytes([0, transport_pdu[1], transport_pdu[2], transport_pdu[3]]);
        let szmic = ((hdr24 >> 23) & 0x01) as u8;
        let seq_zero = ((hdr24 >> 10) & 0x1FFF) as u16;
        let seg_o = ((hdr24 >> 5) & 0x1F) as u8;
        let seg_n = (hdr24 & 0x1F) as u8;
        if seg_o > seg_n || (seg_n as usize) >= 32 {
            return (None, None);
        }
        let body = &transport_pdu[4..];
        if body.is_empty() || body.len() > MAX_SAR_BYTES {
            return (None, None);
        }

        self.evict_expired(now_ms);
        if self.sessions.len() >= 128 && !self.sessions.contains_key(&(src, seq_zero)) {
            if let Some(oldest_k) = self
                .sessions
                .iter()
                .min_by_key(|(_, s)| s.created_ms)
                .map(|(k, _)| *k)
            {
                self.sessions.remove(&oldest_k);
            }
        }

        let seq_auth = reconstruct_seq_auth(seq, seq_zero);
        let slot = self.sessions.entry((src, seq_zero)).or_insert_with(|| SarSlot {
            dst,
            iv_index,
            seq_auth,
            aid,
            szmic,
            seg_n,
            created_ms: now_ms,
            parts: vec![None; (seg_n as usize) + 1],
            received_mask: 0,
        });

        if slot.seg_n != seg_n || slot.aid != aid || slot.seq_auth != seq_auth {
            *slot = SarSlot {
                dst,
                iv_index,
                seq_auth,
                aid,
                szmic,
                seg_n,
                created_ms: now_ms,
                parts: vec![None; (seg_n as usize) + 1],
                received_mask: 0,
            };
        }

        let idx = seg_o as usize;
        if slot.parts[idx].is_none() {
            slot.parts[idx] = Some(body.to_vec());
            slot.received_mask |= 1u32 << seg_o;
        }

        let complete_mask = if seg_n == 31 {
            u32::MAX
        } else {
            (1u32 << ((seg_n as u32) + 1)) - 1
        };

        if slot.received_mask == complete_mask {
            let done = self.sessions.remove(&(src, seq_zero)).expect("slot exists");
            let total_len: usize = done.parts.iter().flatten().map(|v| v.len()).sum();
            let mut enc = Vec::with_capacity(total_len);
            for part in done.parts.into_iter().flatten() {
                enc.extend_from_slice(&part);
            }
            let ack = build_segment_ack_pdu(false, seq_zero, complete_mask);
            return (
                Some(ReassembledAccess {
                    src,
                    dst: done.dst,
                    iv_index: done.iv_index,
                    seq_auth: done.seq_auth,
                    aid: done.aid,
                    szmic: done.szmic,
                    enc_access: enc,
                }),
                Some(ack),
            );
        }

        (None, None)
    }
}

#[inline]
pub fn reconstruct_seq_auth(seq: u32, seq_zero: u16) -> u32 {
    let seq_low = (seq & 0x1FFF) as u16;
    let base = seq & !0x1FFF;
    if seq_low >= seq_zero {
        base | (seq_zero as u32)
    } else {
        base.saturating_sub(0x2000) | (seq_zero as u32)
    }
}

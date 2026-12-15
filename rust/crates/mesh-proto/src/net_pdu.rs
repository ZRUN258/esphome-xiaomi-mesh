//! SIG Mesh Network PDU & Proxy Configuration PDU obfuscation and AES-CCM encryption/decryption.

use mesh_core::crypto::{
    aes128_ccm_decrypt_into, aes128_ccm_decrypt_with_cipher, aes128_ccm_encrypt_with_cipher,
    aes128_ecb_encrypt_with_cipher, Aes128Enc, AesKeyInit,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecryptedNetworkPdu {
    pub iv_index: u32,
    pub nid: u8,
    pub ctl: bool,
    pub ttl: u8,
    pub seq: u32,
    pub src: u16,
    pub dst: u16,
    pub transport_pdu: Vec<u8>,
}

#[inline]
fn build_net_nonce(ctl_ttl: u8, seq: u32, src: u16, iv_index: u32, is_proxy_config: bool) -> ([u8; 13], usize) {
    let tag_len = if is_proxy_config || (ctl_ttl & 0x80) != 0 { 8 } else { 4 };
    let seq24 = seq & 0x00FF_FFFF;
    let mut nonce = [0u8; 13];
    nonce[0] = if is_proxy_config { 0x03 } else { 0x00 };
    nonce[1] = if is_proxy_config { 0x00 } else { ctl_ttl };
    nonce[2] = ((seq24 >> 16) & 0xFF) as u8;
    nonce[3] = ((seq24 >> 8) & 0xFF) as u8;
    nonce[4] = (seq24 & 0xFF) as u8;
    let sbe = src.to_be_bytes();
    nonce[5] = sbe[0];
    nonce[6] = sbe[1];
    // bytes 7..9 remain 0x0000
    let ibe = iv_index.to_be_bytes();
    nonce[9..13].copy_from_slice(&ibe);
    (nonce, tag_len)
}

#[allow(clippy::too_many_arguments)]
pub fn encrypt_network_pdu_with_ciphers(
    nid: u8,
    enc_cipher: &Aes128Enc,
    priv_cipher: &Aes128Enc,
    iv_index: u32,
    ctl: bool,
    ttl: u8,
    seq: u32,
    src: u16,
    dst: u16,
    transport_pdu: &[u8],
    is_proxy_config: bool,
) -> Vec<u8> {
    let ctl_ttl = (if ctl { 0x80 } else { 0x00 }) | (ttl & 0x7F);
    let seq24 = seq & 0x00FF_FFFF;
    let (nonce, tag_len) = build_net_nonce(ctl_ttl, seq24, src, iv_index, is_proxy_config);

    let plain_len = 2 + transport_pdu.len();
    let (ct, tag) = if plain_len <= 64 {
        let mut stack_plain = [0u8; 64];
        stack_plain[0..2].copy_from_slice(&dst.to_be_bytes());
        stack_plain[2..plain_len].copy_from_slice(transport_pdu);
        aes128_ccm_encrypt_with_cipher(enc_cipher, &nonce, &[], &stack_plain[..plain_len], tag_len)
            .expect("AES-CCM encrypt valid network PDU")
    } else {
        let mut plain = Vec::with_capacity(plain_len);
        plain.extend_from_slice(&dst.to_be_bytes());
        plain.extend_from_slice(transport_pdu);
        aes128_ccm_encrypt_with_cipher(enc_cipher, &nonce, &[], &plain, tag_len)
            .expect("AES-CCM encrypt valid network PDU")
    };

    let mut pecb_in = [0u8; 16];
    pecb_in[5..9].copy_from_slice(&iv_index.to_be_bytes());
    let ct_copy = ct.len().min(7);
    pecb_in[9..9 + ct_copy].copy_from_slice(&ct[..ct_copy]);
    if ct_copy < 7 {
        let rem = (7 - ct_copy).min(tag.len());
        pecb_in[9 + ct_copy..9 + ct_copy + rem].copy_from_slice(&tag[..rem]);
    }
    let pecb = aes128_ecb_encrypt_with_cipher(priv_cipher, &pecb_in);

    let p_hi = u32::from_be_bytes([pecb[0], pecb[1], pecb[2], pecb[3]]);
    let p_lo = u16::from_be_bytes([pecb[4], pecb[5]]);
    let hdr_hi = (((ctl_ttl as u32) << 24) | seq24) ^ p_hi;
    let obf_src = src ^ p_lo;
    let ivi_nid = (((iv_index as u8) & 1) << 7) | (nid & 0x7F);

    let mut out = Vec::with_capacity(7 + ct.len() + tag.len());
    out.push(ivi_nid);
    out.extend_from_slice(&hdr_hi.to_be_bytes());
    out.extend_from_slice(&obf_src.to_be_bytes());
    out.extend_from_slice(&ct);
    out.extend_from_slice(&tag);
    out
}

#[allow(clippy::too_many_arguments)]
pub fn encrypt_network_pdu(
    nid: u8,
    enc_key: &[u8; 16],
    priv_key: &[u8; 16],
    iv_index: u32,
    ctl: bool,
    ttl: u8,
    seq: u32,
    src: u16,
    dst: u16,
    transport_pdu: &[u8],
    is_proxy_config: bool,
) -> Vec<u8> {
    let enc_cipher = Aes128Enc::new(enc_key.into());
    let priv_cipher = Aes128Enc::new(priv_key.into());
    encrypt_network_pdu_with_ciphers(
        nid,
        &enc_cipher,
        &priv_cipher,
        iv_index,
        ctl,
        ttl,
        seq,
        src,
        dst,
        transport_pdu,
        is_proxy_config,
    )
}

pub fn decrypt_network_pdu_with_ciphers(
    pdu: &[u8],
    expected_nid: u8,
    enc_cipher: &Aes128Enc,
    priv_cipher: &Aes128Enc,
    iv_index: u32,
    is_proxy_config: bool,
) -> Option<DecryptedNetworkPdu> {
    if pdu.len() < 14 {
        return None;
    }
    let b0 = pdu[0];
    let ivi = (b0 >> 7) & 0x01;
    let pdu_nid = b0 & 0x7F;
    if pdu_nid != (expected_nid & 0x7F) {
        return None;
    }

    let eff_iv = if (iv_index & 1) == (ivi as u32) {
        iv_index
    } else if iv_index > 0 {
        iv_index - 1
    } else {
        return None;
    };

    let mut pecb_in = [0u8; 16];
    pecb_in[5..9].copy_from_slice(&eff_iv.to_be_bytes());
    pecb_in[9..16].copy_from_slice(&pdu[7..14]);
    let pecb = aes128_ecb_encrypt_with_cipher(priv_cipher, &pecb_in);

    let obf_hi = u32::from_be_bytes([pdu[1], pdu[2], pdu[3], pdu[4]]);
    let obf_src = u16::from_be_bytes([pdu[5], pdu[6]]);
    let p_hi = u32::from_be_bytes([pecb[0], pecb[1], pecb[2], pecb[3]]);
    let p_lo = u16::from_be_bytes([pecb[4], pecb[5]]);

    let hdr_hi = obf_hi ^ p_hi;
    let ctl_ttl = ((hdr_hi >> 24) & 0xFF) as u8;
    let seq = hdr_hi & 0x00FF_FFFF;
    let src = obf_src ^ p_lo;
    if !is_proxy_config && !(0x0001..=0x7FFF).contains(&src) {
        return None;
    }

    let ctl = (ctl_ttl & 0x80) != 0;
    let ttl = ctl_ttl & 0x7F;
    let (nonce, tag_len) = build_net_nonce(ctl_ttl, seq, src, eff_iv, is_proxy_config);
    if pdu.len() < 9 + tag_len {
        return None;
    }
    let body = &pdu[7..];
    let split = body.len() - tag_len;
    if split <= 64 {
        let mut plain = [0u8; 64];
        let n = aes128_ccm_decrypt_into(
            enc_cipher,
            &nonce,
            &[],
            &body[..split],
            &body[split..],
            &mut plain[..split],
        )
        .ok()?;
        if n < 2 {
            return None;
        }
        let dst = u16::from_be_bytes([plain[0], plain[1]]);
        return Some(DecryptedNetworkPdu {
            iv_index: eff_iv,
            nid: pdu_nid,
            ctl,
            ttl,
            seq,
            src,
            dst,
            transport_pdu: plain[2..n].to_vec(),
        });
    }
    let plain = aes128_ccm_decrypt_with_cipher(
        enc_cipher,
        &nonce,
        &[],
        &body[..split],
        &body[split..],
    )
    .ok()?;
    if plain.len() < 2 {
        return None;
    }
    let dst = u16::from_be_bytes([plain[0], plain[1]]);
    Some(DecryptedNetworkPdu {
        iv_index: eff_iv,
        nid: pdu_nid,
        ctl,
        ttl,
        seq,
        src,
        dst,
        transport_pdu: plain[2..].to_vec(),
    })
}

pub fn decrypt_network_pdu(
    pdu: &[u8],
    expected_nid: u8,
    enc_key: &[u8; 16],
    priv_key: &[u8; 16],
    iv_index: u32,
    is_proxy_config: bool,
) -> Option<DecryptedNetworkPdu> {
    let enc_cipher = Aes128Enc::new(enc_key.into());
    let priv_cipher = Aes128Enc::new(priv_key.into());
    decrypt_network_pdu_with_ciphers(pdu, expected_nid, &enc_cipher, &priv_cipher, iv_index, is_proxy_config)
}

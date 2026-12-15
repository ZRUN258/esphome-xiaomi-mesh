//! SIG Mesh cryptography adapters built directly atop `smarthome-core::mesh-core::crypto`.

pub use mesh_core::crypto::{
    aes128_cbc_decrypt, aes128_cbc_encrypt, aes128_ccm_decrypt, aes128_ccm_encrypt, aes128_cmac,
    aes128_ctr_xor, aes128_ecb_encrypt, ccm_keystream_xor, ct_eq, derive_beacon_key,
    derive_identity_key, hkdf_sha256, mesh_k1, mesh_k2, mesh_k3, mesh_k4, mesh_s1,
    rgb_to_hsl16, sar_encode, sha256_bytes, verify_secure_network_beacon,
};

pub const MESH_GROUP_ADDR_MIN: u16 = 0xC000;
pub const MESH_GROUP_ADDR_MAX: u16 = 0xFEFF;

#[inline]
pub const fn is_group_address(addr: u16) -> bool {
    addr >= MESH_GROUP_ADDR_MIN && addr <= MESH_GROUP_ADDR_MAX
}

/// Match `0x1828` GATT Proxy Service Data (`0x00` Network ID or `0x01` Node Identity) against known addresses.
pub fn match_proxy_service_data(
    service_data: &[u8],
    network_id: &[u8; 8],
    identity_key: Option<&[u8; 16]>,
    known_addresses: &[u16],
) -> (bool, Option<u16>) {
    if service_data.is_empty() {
        return (false, None);
    }
    match service_data[0] {
        0x00 if service_data.len() >= 9 => (ct_eq(&service_data[1..9], network_id), None),
        0x01 if service_data.len() >= 17 && !known_addresses.is_empty() => {
            let Some(id_key) = identity_key else {
                return (false, None);
            };
            let adv_hash = &service_data[1..9];
            let mut blk = [0u8; 16];
            blk[6..14].copy_from_slice(&service_data[9..17]);
            for &addr in known_addresses {
                let be = addr.to_be_bytes();
                blk[14] = be[0];
                blk[15] = be[1];
                let out = aes128_ecb_encrypt(id_key, &blk);
                if ct_eq(&out[8..16], adv_hash) {
                    return (true, Some(addr));
                }
            }
            (false, None)
        }
        _ => (false, None),
    }
}

/// Xiaomi BLE Mesh 2.0 HKDF session key derivation (SHA-256) matching provisioning/rekey.
pub fn derive_mesh2_hkdf_key(ikm: &[u8], salt: &[u8], info: &[u8], out_len: usize) -> anyhow::Result<Vec<u8>> {
    hkdf_sha256(salt, ikm, info, out_len)
}

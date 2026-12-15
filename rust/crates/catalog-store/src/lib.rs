//! Compile-time `.rodata` MIoT BLE Mesh catalog backed by `smarthome-core::catalog-engine` (`UHCB`).
//!
//! Zero runtime disk reads and zero Python heap overhead for catalog storage.

use anyhow::Result;
use catalog_engine::{extract_entity_slot_specs, CachedCatalog, CatalogArchive, CatalogStats, EntitySlotSpec};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::OnceLock;

static CATALOG_BLOB: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/miot_mesh_catalog.uhcb"));

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct CatalogCounts {
    pub total_models: usize,
    pub bundled_specs: usize,
    pub dt_count: usize,
    pub template_count: usize,
}

static ARCHIVE: OnceLock<CatalogArchive> = OnceLock::new();
static CACHED: OnceLock<CachedCatalog> = OnceLock::new();
static COUNTS: OnceLock<CatalogCounts> = OnceLock::new();

fn archive() -> CatalogArchive {
    *ARCHIVE.get_or_init(|| CatalogArchive::from_bytes(CATALOG_BLOB).expect("valid embedded UHCB catalog"))
}

fn cached() -> &'static CachedCatalog {
    CACHED.get_or_init(|| CachedCatalog::new(CATALOG_BLOB, 64).expect("valid embedded UHCB catalog"))
}

pub fn rodata_bytes() -> usize {
    archive().archive_bytes()
}

pub fn counts() -> CatalogCounts {
    *COUNTS.get_or_init(|| {
        let raw = archive()
            .get_raw_json("__meta__:counts")
            .ok()
            .flatten()
            .expect("__meta__:counts present");
        serde_json::from_slice(&raw).expect("valid catalog counts json")
    })
}

pub fn stats() -> CatalogStats {
    cached().stats()
}

pub fn clear_cache() {
    cached().clear_cache();
}

pub fn lookup_model_urn(model: &str) -> Option<String> {
    let key = format!("m:{}", model.trim().to_ascii_lowercase());
    let bytes = cached().get_json_bytes(&key).ok()??;
    String::from_utf8(bytes).ok()
}

pub fn lookup_template_by_urn(urn: &str) -> Option<Vec<u8>> {
    let key = format!("t:{}", urn.trim());
    cached().get_json_bytes(&key).ok()?
}

pub fn lookup_template_for_model(model: &str) -> Option<(String, Vec<u8>)> {
    let urn = lookup_model_urn(model)?;
    let tpl = lookup_template_by_urn(&urn)?;
    Some((urn, tpl))
}

pub fn all_models() -> Result<Vec<String>> {
    let raw = archive()
        .get_raw_json("__meta__:models_list")?
        .unwrap_or_else(|| b"[]".to_vec());
    Ok(serde_json::from_slice(&raw)?)
}

pub fn bundled_urns() -> Result<BTreeMap<String, usize>> {
    let raw = archive()
        .get_raw_json("__meta__:bundled_urns")?
        .unwrap_or_else(|| b"{}".to_vec());
    Ok(serde_json::from_slice(&raw)?)
}

/// Convert compact template `{"s": [{"i":..., "t":..., "p": [...]}]}` into `extract_entity_slot_specs` input
/// or parse directly from a full MIoT spec JSON document.
pub fn extract_template_slot_specs(compact_json: &[u8]) -> Result<Vec<EntitySlotSpec>> {
    let val: serde_json::Value = serde_json::from_slice(compact_json)?;
    if val.get("services").is_some() {
        return extract_entity_slot_specs(compact_json);
    }
    let mut slots = Vec::new();
    let Some(services) = val.get("s").and_then(|v| v.as_array()) else {
        return Ok(slots);
    };
    for svc in services {
        let siid = svc.get("i").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
        if siid == 0 {
            continue;
        }
        let Some(props) = svc.get("p").and_then(|v| v.as_array()) else {
            continue;
        };
        for prop in props {
            let piid = prop.get("i").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
            if piid == 0 {
                continue;
            }
            let prop_name = prop
                .get("t")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let format = prop
                .get("f")
                .and_then(|v| v.as_str())
                .unwrap_or("string")
                .to_string();
            let acc_str = prop.get("a").and_then(|v| v.as_str()).unwrap_or("");
            let mut mask = 0u8;
            if acc_str.contains('r') {
                mask |= 0x01;
            }
            if acc_str.contains('w') {
                mask |= 0x02;
            }
            if acc_str.contains('n') {
                mask |= 0x04;
            }
            slots.push(EntitySlotSpec {
                siid,
                piid,
                prop_name,
                format,
                access_mask: mask,
            });
        }
    }
    Ok(slots)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rodata_catalog_loaded_zero_io() {
        let c = counts();
        assert_eq!(c.total_models, 4498);
        assert_eq!(c.bundled_specs, 337);
        assert!(rodata_bytes() > 10_000);
        let urn = lookup_model_urn("090615.switch.09dh1").expect("model present");
        assert!(urn.starts_with("urn:miot-spec-v2:device:"));
        let (c2_urn, tpl) = lookup_template_for_model("linp.curtain.c2").expect("curtain c2 bundled");
        assert!(c2_urn.contains("curtain"));
        let slots = extract_template_slot_specs(&tpl).unwrap();
        assert!(!slots.is_empty());
    }
}

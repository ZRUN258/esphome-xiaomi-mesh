//! Compile-time `.rodata` MIoT BLE Mesh catalog backed by `smarthome-core::catalog-engine` (`UHCB`).
//!
//! Zero runtime disk reads and zero Python heap overhead for catalog storage.

pub use catalog_engine::CatalogStats;
use catalog_engine::{
    extract_entity_slot_specs, CachedCatalog, CatalogArchive, EntitySlotSpec,
};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock};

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
static MODELS_LIST: OnceLock<Vec<String>> = OnceLock::new();
static BUNDLED_URNS: OnceLock<BTreeMap<String, usize>> = OnceLock::new();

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
    let bytes = cached().get_json_arc(&key).ok()??;
    std::str::from_utf8(&bytes).ok().map(ToString::to_string)
}

pub fn bundled_urns_map() -> &'static BTreeMap<String, usize> {
    BUNDLED_URNS.get_or_init(|| {
        let raw = archive()
            .get_raw_json("__meta__:bundled_urns")
            .ok()
            .flatten()
            .unwrap_or_else(|| b"{}".to_vec());
        serde_json::from_slice(&raw).unwrap_or_default()
    })
}

pub fn all_models_slice() -> &'static [String] {
    MODELS_LIST.get_or_init(|| {
        let raw = archive()
            .get_raw_json("__meta__:models_list")
            .ok()
            .flatten()
            .unwrap_or_else(|| b"[]".to_vec());
        serde_json::from_slice(&raw).unwrap_or_default()
    })
}

#[inline]
pub fn has_template(urn: &str) -> bool {
    let trimmed = urn.trim();
    if trimmed.is_empty() {
        return false;
    }
    if let Some(map) = BUNDLED_URNS.get() {
        return map.contains_key(trimmed);
    }
    let ti_key = format!("ti:{trimmed}");
    archive().contains_key(&ti_key).unwrap_or(false)
}

pub fn lookup_template_arc_by_urn(urn: &str) -> Option<Arc<[u8]>> {
    let trimmed = urn.trim();
    let idx: usize = if let Some(map) = BUNDLED_URNS.get() {
        *map.get(trimmed)?
    } else {
        let ti_key = format!("ti:{trimmed}");
        let idx_bytes = cached().get_json_arc(&ti_key).ok()??;
        std::str::from_utf8(&idx_bytes).ok()?.trim().parse().ok()?
    };
    let tpl_key = format!("tpl:{idx}");
    cached().get_json_arc(&tpl_key).ok()?
}

pub fn lookup_template_by_urn(urn: &str) -> Option<Vec<u8>> {
    lookup_template_arc_by_urn(urn).map(|arc| arc.to_vec())
}

pub fn lookup_template_arc_for_model(model: &str) -> Option<(String, Arc<[u8]>)> {
    let urn = lookup_model_urn(model)?;
    let tpl = lookup_template_arc_by_urn(&urn)?;
    Some((urn, tpl))
}

pub fn lookup_template_for_model(model: &str) -> Option<(String, Vec<u8>)> {
    let urn = lookup_model_urn(model)?;
    let tpl = lookup_template_by_urn(&urn)?;
    Some((urn, tpl))
}

pub fn all_models() -> serde_json::Result<Vec<String>> {
    Ok(all_models_slice().to_vec())
}

pub fn bundled_urns() -> serde_json::Result<BTreeMap<String, usize>> {
    Ok(bundled_urns_map().clone())
}

#[derive(Deserialize)]
struct CompactDoc<'a> {
    #[serde(default, borrow)]
    s: Option<Vec<CompactSvc<'a>>>,
    #[serde(default)]
    services: Option<serde::de::IgnoredAny>,
}

#[derive(Deserialize)]
struct CompactSvc<'a> {
    #[serde(default)]
    i: u32,
    #[serde(default, borrow)]
    p: Vec<CompactProp<'a>>,
}

#[derive(Deserialize)]
struct CompactProp<'a> {
    #[serde(default)]
    i: u32,
    #[serde(default, borrow)]
    t: Cow<'a, str>,
    #[serde(default, borrow)]
    f: Option<Cow<'a, str>>,
    #[serde(default, borrow)]
    a: Option<Cow<'a, str>>,
}

/// Convert compact template `{"s": [{"i":..., "t":..., "p": [...]}]}` into `extract_entity_slot_specs` input
/// or parse directly from a full MIoT spec JSON document using borrowed zero-DOM serde structs.
pub fn extract_template_slot_specs(compact_json: &[u8]) -> serde_json::Result<Vec<EntitySlotSpec>> {
    let doc: CompactDoc<'_> = serde_json::from_slice(compact_json)?;
    if doc.services.is_some() {
        return extract_entity_slot_specs(compact_json);
    }
    let Some(services) = doc.s else {
        return Ok(Vec::new());
    };
    let total_props: usize = services.iter().map(|s| s.p.len()).sum();
    let mut slots = Vec::with_capacity(total_props);
    for svc in services {
        if svc.i == 0 {
            continue;
        }
        for prop in svc.p {
            if prop.i == 0 {
                continue;
            }
            let acc_str = prop.a.as_deref().unwrap_or("");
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
                siid: svc.i,
                piid: prop.i,
                prop_name: prop.t.into_owned(),
                format: prop
                    .f
                    .map(Cow::into_owned)
                    .unwrap_or_else(|| "string".to_string()),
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
        assert!(has_template(&c2_urn));
        assert!(!has_template("urn:miot-spec-v2:device:nonexistent:0000:1"));
        // Verify has_template did not force deserializing all 337 URNs into BUNDLED_URNS
        assert!(BUNDLED_URNS.get().is_none());
        let slots = extract_template_slot_specs(&tpl).unwrap();
        assert!(!slots.is_empty());
        let st = stats();
        assert!(st.total_entries > 0);
        assert!(st.rodata_bytes > 0);
        assert!(st.entry_cached_bytes > 0);
        assert!(st.block_cached_bytes >= st.block_allocated_bytes || st.block_cached_entries > 0);
    }
}

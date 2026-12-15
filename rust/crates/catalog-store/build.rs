use anyhow::{Context, Result};
use catalog_engine::CatalogBuilder;
use flate2::read::GzDecoder;
use serde::Serialize;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::io::Read;
use std::path::PathBuf;

const DEVICE_URN_PREFIX: &str = "urn:miot-spec-v2:device:";

fn expand_catalog_urn(raw: &str, dt_table: &[String], model: &str) -> String {
    let s = raw.trim();
    if s.is_empty() || s.starts_with("urn:") || dt_table.is_empty() {
        return s.to_string();
    }
    let Some((di_str, rest)) = s.split_once(':') else {
        return s.to_string();
    };
    let Ok(di) = di_str.parse::<usize>() else {
        return s.to_string();
    };
    if di >= dt_table.len() {
        return s.to_string();
    }
    let mut parts: Vec<String> = rest.split(':').map(ToString::to_string).collect();
    if let Some(first) = parts.first_mut() {
        if first == "~" && !model.is_empty() {
            let mp: Vec<&str> = model.split('.').collect();
            *first = if mp.len() >= 2 {
                format!("{}-{}", mp[0], mp[mp.len() - 1])
            } else {
                model.to_string()
            };
        }
    }
    format!("{}{}:{}", DEVICE_URN_PREFIX, dt_table[di], parts.join(":"))
}

#[derive(Serialize)]
struct CatalogCounts {
    total_models: usize,
    bundled_specs: usize,
    dt_count: usize,
    template_count: usize,
}

fn main() -> Result<()> {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR")?);
    let asset_path = manifest_dir.join("../../assets/miot_mesh_catalog.json.gz");
    println!("cargo:rerun-if-changed={}", asset_path.display());

    let gz_bytes = fs::read(&asset_path)
        .with_context(|| format!("missing bundled catalog asset at {}", asset_path.display()))?;
    let mut decoder = GzDecoder::new(&gz_bytes[..]);
    let mut raw_json = Vec::with_capacity(gz_bytes.len() * 4);
    decoder.read_to_end(&mut raw_json)?;
    let root: Value = serde_json::from_slice(&raw_json)?;

    let dt_table: Vec<String> = root
        .get("dt")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(ToString::to_string))
                .collect()
        })
        .unwrap_or_default();

    let templates: Vec<&Value> = root
        .get("templates")
        .and_then(|v| v.as_array())
        .map(|arr| arr.iter().collect())
        .unwrap_or_default();

    let mut builder = CatalogBuilder::new();
    let mut model_keys: BTreeSet<String> = BTreeSet::new();
    if let Some(models_obj) = root.get("models").and_then(|v| v.as_object()) {
        for (model_raw, compact_val) in models_obj {
            let model_l = model_raw.to_ascii_lowercase();
            let compact = compact_val.as_str().unwrap_or("");
            let full_urn = expand_catalog_urn(compact, &dt_table, &model_l);
            builder.insert_bytes(format!("m:{model_l}"), full_urn.as_bytes());
            model_keys.insert(model_l);
        }
    }

    for (idx, tpl) in templates.iter().enumerate() {
        let tpl_bytes = serde_json::to_vec(tpl)?;
        builder.insert_bytes(format!("tpl:{idx}"), &tpl_bytes);
    }

    let mut bundled_urns: BTreeMap<String, usize> = BTreeMap::new();
    if let Some(urn_tpl) = root.get("urn_tpl").and_then(|v| v.as_object()) {
        for (raw_urn, idx_val) in urn_tpl {
            let Some(idx) = idx_val.as_u64().map(|v| v as usize) else {
                continue;
            };
            if idx < templates.len() {
                let expanded_urn = expand_catalog_urn(raw_urn, &dt_table, "");
                builder.insert_bytes(format!("ti:{expanded_urn}"), idx.to_string().as_bytes());
                bundled_urns.insert(expanded_urn, idx);
            }
        }
    }

    let models_list: Vec<String> = model_keys.into_iter().collect();
    let counts = CatalogCounts {
        total_models: models_list.len(),
        bundled_specs: bundled_urns.len(),
        dt_count: dt_table.len(),
        template_count: templates.len(),
    };

    builder.insert_json("__meta__:counts", &counts)?;
    builder.insert_json("__meta__:models_list", &models_list)?;
    builder.insert_json("__meta__:bundled_urns", &bundled_urns)?;

    let archive_bytes = builder.build_bytes()?;
    let out_dir = PathBuf::from(env::var("OUT_DIR")?);
    fs::write(out_dir.join("miot_mesh_catalog.uhcb"), archive_bytes)?;
    Ok(())
}

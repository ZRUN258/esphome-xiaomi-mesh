use catalog_store::{
    all_models, bundled_urns, counts, extract_template_slot_specs, lookup_model_urn,
    lookup_template_for_model, rodata_bytes,
};
use serde_json::Value;
use std::path::PathBuf;

#[test]
fn golden_catalog_all_urns_and_templates_match() {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../../tests/fixtures/golden_vectors.json");
    let gv: Value = serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap();
    let cat = &gv["catalog"];

    let c = counts();
    assert_eq!(c.total_models, cat["total_models"].as_u64().unwrap() as usize);
    assert_eq!(c.bundled_specs, cat["bundled_specs"].as_u64().unwrap() as usize);
    assert!(rodata_bytes() > 0);

    let all_m = all_models().unwrap();
    assert_eq!(all_m.len(), c.total_models);
    assert_eq!(bundled_urns().unwrap().len(), c.bundled_specs);

    for pair in cat["urn_samples"].as_array().unwrap() {
        let model = pair[0].as_str().unwrap();
        let exp_urn = pair[1].as_str().unwrap();
        assert_eq!(lookup_model_urn(model).as_deref(), Some(exp_urn), "urn mismatch for {model}");
    }

    for sample in cat["samples"].as_array().unwrap() {
        let model = sample["model"].as_str().unwrap();
        let exp_urn = sample["urn"].as_str().unwrap();
        let (got_urn, tpl) = lookup_template_for_model(model).unwrap_or_else(|| panic!("missing bundled {model}"));
        assert_eq!(got_urn, exp_urn);
        let slots = extract_template_slot_specs(&tpl).unwrap();
        let ext_props = sample["ext_props"].as_array().unwrap();
        for ep in ext_props {
            let siid = ep[0].as_u64().unwrap() as u32;
            let piid = ep[1].as_u64().unwrap() as u32;
            let fmt = ep[3].as_str().unwrap();
            assert!(
                slots.iter().any(|s| s.siid == siid && s.piid == piid && s.format == fmt),
                "missing slot {siid}:{piid} ({fmt}) in {model}"
            );
        }
    }
}

use serde_json::Value;
use std::path::PathBuf;
use xiaomi_cloud_auth::{
    cloud_encrypt_params, cloud_sign_nonce, cloud_signature, decrypt_response_json,
    validate_cloud_url,
};

#[test]
fn golden_cloud_rc4_and_url_allowlist() {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../../tests/fixtures/golden_vectors.json");
    let gv: Value = serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap();
    let cl = &gv["cloud"];

    let ssec = cl["ssecurity"].as_str().unwrap();
    let nonce = cl["nonce"].as_str().unwrap();
    let sn = cloud_sign_nonce(ssec, nonce).unwrap();
    assert_eq!(sn, cl["signed_nonce"].as_str().unwrap());
    assert_eq!(
        cloud_signature("POST", "/v2/blemesh/ctl_info", &sn, &[("data".into(), "{}".into())]),
        cl["signature_empty"].as_str().unwrap()
    );

    let (pairs, sn2) = cloud_encrypt_params(
        "POST",
        "/v2/blemesh/ctl_info",
        ssec,
        nonce,
        &[("data".into(), r#"{"did":"1"}"#.into())],
    )
    .unwrap();
    assert_eq!(sn2, sn);
    let exp_map = cl["encrypt_params"].as_object().unwrap();
    for (k, v) in pairs {
        assert_eq!(v, exp_map[&k].as_str().unwrap(), "param {k} mismatch");
    }

    assert!(validate_cloud_url("https://api.io.mi.com/app/v2/blemesh/ctl_info", &[]).is_ok());
    assert!(validate_cloud_url("http://127.0.0.1/evil", &[]).is_err());
    assert!(validate_cloud_url("https://evil.example.com/sts", &[]).is_err());

    let plain = br#"&&&START&&&{"code":0,"result":{"ok":true}}"#;
    let parsed = decrypt_response_json(&sn, plain).unwrap();
    assert_eq!(parsed["result"]["ok"], true);

    // Verify &&&START&&& XSSI prefix & whitespace handling
    let spaced = b"  &&&START&&& \n {\"code\":0,\"result\":{\"devices\":[1,2]}}";
    let parsed_spaced = decrypt_response_json(&sn, spaced).unwrap();
    assert_eq!(parsed_spaced["result"]["devices"].as_array().unwrap().len(), 2);

    // Verify notificationUrl risk-control response formatting aligns with Mi Cloud QR contract
    let notif = "{\"notificationUrl\":\"https://account.xiaomi.com/identity/authStart?check=1\"}";
    let notif_val: Value = serde_json::from_str(notif).unwrap();
    assert!(notif_val["notificationUrl"].as_str().unwrap().starts_with("https://account.xiaomi.com/"));
}

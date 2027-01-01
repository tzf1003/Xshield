//! One request for every step and parameter of a recipe (`tests/data/takeover/steps.json`), made
//! by `CryptoJS`, sm-crypto, `JSEncrypt` and Node.

use std::collections::BTreeMap;
use std::path::PathBuf;

use openssl::pkey::PKey;
use serde_json::{Value, json};
use xshield_judge::takeover::{Keys, Request};
use zeroize::Zeroizing;

use super::{check_opened, engine, text};

fn cases() -> Vec<Value> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/data/takeover/steps.json");
    serde_json::from_slice(&std::fs::read(path).expect("read")).expect("json")
}

fn run(case: &Value, secrets: BTreeMap<String, Zeroizing<String>>) {
    let name = text(&case["name"]);
    let engine = engine(&json!({ "recipes": [case["recipe"]] }), secrets);
    let request = Request {
        path: "/s/x",
        query: case["query"].as_str().unwrap_or_default(),
        headers: &[("content-type", b"application/json")],
        body: text(&case["body"]).as_bytes(),
    };
    let recipe = engine
        .recipe_for(&request)
        .unwrap_or_else(|| panic!("{name}: no recipe"));
    let opened = engine.open_request(recipe, &request, &Keys::default());
    check_opened(&opened.outcome, &case["opens"], name);
    assert!(opened.forward().is_unchanged(), "{name}: forwarded changed");
}

fn secrets(case: &Value) -> BTreeMap<String, Zeroizing<String>> {
    case["secrets"]
        .as_object()
        .expect("secrets")
        .iter()
        .map(|(name, value)| (name.clone(), Zeroizing::new(text(value).to_owned())))
        .collect()
}

/// The PEM forms of a private key given as base64 DER, made here so that no PEM is kept in files.
fn pem_forms(der: &str) -> Vec<String> {
    let Ok(der) = openssl::base64::decode_block(der) else {
        return Vec::new();
    };
    let Ok(key) = PKey::private_key_from_der(&der) else {
        return Vec::new();
    };
    let mut forms = vec![key.private_key_to_pem_pkcs8().expect("PKCS#8")];
    if let Ok(rsa) = key.rsa() {
        forms.push(rsa.private_key_to_pem().expect("PKCS#1"));
    }
    forms
        .into_iter()
        .map(|pem| String::from_utf8(pem).expect("text"))
        .collect()
}

#[test]
fn every_step_opens_as_the_libraries_wrote_it() {
    let all = cases();
    assert!(!all.is_empty());
    let mut as_pem = 0;
    for case in &all {
        run(case, secrets(case));
        let given = secrets(case);
        for (name, value) in &given {
            for pem in pem_forms(value) {
                let mut changed = given.clone();
                changed.insert(name.clone(), Zeroizing::new(pem));
                run(case, changed);
                as_pem += 1;
            }
        }
    }
    assert!(as_pem > 0);
}

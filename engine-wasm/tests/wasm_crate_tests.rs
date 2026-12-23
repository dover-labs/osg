use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use osg_engine_wasm::{
    compute_bundle_sha256, evaluate_request_bytes, free_engine_handle,
    load_engine_from_bundle_bytes, BundleFiles, BundleVersionEntry,
};

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("engine-wasm has parent repo root")
        .to_path_buf()
}

fn parse_cargo_lock_packages(text: &str) -> BTreeMap<String, String> {
    let mut pkgs = BTreeMap::new();
    let mut cur_name: Option<String> = None;
    let mut cur_ver: Option<String> = None;

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line == "[[package]]" {
            if let (Some(n), Some(v)) = (cur_name.take(), cur_ver.take()) {
                pkgs.insert(n, v);
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix("name = \"") {
            if let Some(val) = rest.strip_suffix('"') {
                cur_name = Some(val.to_string());
            }
        } else if let Some(rest) = line.strip_prefix("version = \"") {
            if let Some(val) = rest.strip_suffix('"') {
                cur_ver = Some(val.to_string());
            }
        }
    }
    if let (Some(n), Some(v)) = (cur_name, cur_ver) {
        pkgs.insert(n, v);
    }
    pkgs
}

fn build_utopia_bundle_json() -> String {
    let dir = repo_root().join("engine/tests/fixtures/utopia");
    let read_lf = |p: PathBuf| fs::read_to_string(p).unwrap().replace("\r\n", "\n");

    let mut versions = vec![
        BundleVersionEntry {
            name: "act_beta_2026.json".to_string(),
            content: read_lf(dir.join("versions/act_beta_2026.json")),
        },
        BundleVersionEntry {
            name: "act_gamma_2027.json".to_string(),
            content: read_lf(dir.join("versions/act_gamma_2027.json")),
        },
    ];
    versions.sort_by(|a, b| a.name.cmp(&b.name));

    let files = BundleFiles {
        jurisdiction_json: read_lf(dir.join("jurisdiction.json")),
        rule_json: read_lf(dir.join("rule.json")),
        constants_jsonl: read_lf(dir.join("constants.jsonl")),
        forks_jsonl: read_lf(dir.join("forks.jsonl")),
        evidence_jsonl: read_lf(dir.join("evidence.jsonl")),
        provisions_jsonl: read_lf(dir.join("provisions.jsonl")),
        versions,
    };
    let hash = compute_bundle_sha256(&files);

    serde_json::json!({
        "bundle_format_version": "0.1",
        "sha256": hash,
        "files": {
            "jurisdiction_json": files.jurisdiction_json,
            "rule_json": files.rule_json,
            "constants_jsonl": files.constants_jsonl,
            "forks_jsonl": files.forks_jsonl,
            "evidence_jsonl": files.evidence_jsonl,
            "provisions_jsonl": files.provisions_jsonl,
            "versions": files.versions.iter().map(|v| serde_json::json!({
                "name": v.name,
                "content": v.content,
            })).collect::<Vec<_>>(),
        }
    })
    .to_string()
}

#[test]
fn test_lockfiles_share_exact_crate_versions() {
    let root = repo_root();
    let engine_lock = fs::read_to_string(root.join("engine/Cargo.lock")).expect("engine/Cargo.lock");
    let wasm_lock =
        fs::read_to_string(root.join("engine-wasm/Cargo.lock")).expect("engine-wasm/Cargo.lock");

    let engine_pkgs = parse_cargo_lock_packages(&engine_lock);
    let wasm_pkgs = parse_cargo_lock_packages(&wasm_lock);

    let mut shared_count = 0usize;
    for (name, eng_ver) in &engine_pkgs {
        if let Some(wasm_ver) = wasm_pkgs.get(name) {
            shared_count += 1;
            assert_eq!(
                eng_ver, wasm_ver,
                "lockfile version mismatch for shared crate '{name}': engine={eng_ver}, engine-wasm={wasm_ver}"
            );
        }
    }
    assert!(
        shared_count >= 10,
        "expected >= 10 shared crates between engine and engine-wasm lockfiles, found {shared_count}"
    );
    assert_eq!(wasm_pkgs.get("serde").map(String::as_str), Some("1.0.230"));
    assert_eq!(
        wasm_pkgs.get("serde_json").map(String::as_str),
        Some("1.0.157")
    );
}

#[test]
fn test_bundle_error_cases_return_error_values() {
    let valid = build_utopia_bundle_json();

    let mut parsed: serde_json::Value = serde_json::from_str(&valid).unwrap();
    parsed["sha256"] = serde_json::json!(
        "0000000000000000000000000000000000000000000000000000000000000000"
    );
    let bad_hash = load_engine_from_bundle_bytes(parsed.to_string().as_bytes())
        .expect_err("hash mismatch must error");
    assert_eq!(bad_hash.kind, "bundle_hash_mismatch");

    let truncated = &valid.as_bytes()[..valid.len() / 2];
    let trunc_err =
        load_engine_from_bundle_bytes(truncated).expect_err("truncated bundle must error");
    assert_eq!(trunc_err.kind, "invalid_bundle");

    let mut bad_ver: serde_json::Value = serde_json::from_str(&valid).unwrap();
    bad_ver["bundle_format_version"] = serde_json::json!("9.9");
    let ver_err = load_engine_from_bundle_bytes(bad_ver.to_string().as_bytes())
        .expect_err("unknown version must error");
    assert_eq!(ver_err.kind, "unsupported_bundle_version");

    assert_eq!(
        load_engine_from_bundle_bytes(b"").unwrap_err().kind,
        "invalid_bundle"
    );
    assert_eq!(
        load_engine_from_bundle_bytes(&[0xff, 0xfe, 0xfd])
            .unwrap_err()
            .kind,
        "invalid_utf8"
    );
}

#[test]
fn test_bad_calls_never_trap_and_engine_survives_errors() {
    let valid = build_utopia_bundle_json();
    let loaded = load_engine_from_bundle_bytes(valid.as_bytes()).expect("load utopia");
    let handle = loaded.handle;

    assert_eq!(
        evaluate_request_bytes(999_999, br#"{"facts_json":"{}","date":"2026-07-01"}"#)
            .unwrap_err()
            .kind,
        "invalid_handle"
    );
    assert_eq!(
        evaluate_request_bytes(0, br#"{"facts_json":"{}","date":"2026-07-01"}"#)
            .unwrap_err()
            .kind,
        "invalid_handle"
    );

    assert_eq!(
        evaluate_request_bytes(handle, &[0xff, 0xfe, 0x80])
            .unwrap_err()
            .kind,
        "invalid_utf8"
    );

    assert_eq!(
        evaluate_request_bytes(handle, b"").unwrap_err().kind,
        "invalid_request"
    );

    assert_eq!(
        evaluate_request_bytes(handle, b"{{garbled").unwrap_err().kind,
        "invalid_request"
    );

    let ok = evaluate_request_bytes(
        handle,
        br#"{"facts_json":"{\"entity_class\":\"exempt\"}","date":"2026-07-01"}"#,
    )
    .expect("engine still works after errors");
    let v: serde_json::Value = serde_json::from_str(&ok).unwrap();
    assert_eq!(v["working_answer"]["required_bond_crd"], "110000.00");

    assert!(free_engine_handle(handle));
    assert!(!free_engine_handle(handle));
    assert_eq!(
        evaluate_request_bytes(handle, br#"{"facts_json":"{}","date":"2026-07-01"}"#)
            .unwrap_err()
            .kind,
        "invalid_handle"
    );
}

#[test]
fn test_engine_wasm_source_has_single_unsafe_and_no_float() {
    let src_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut unsafe_blocks = 0usize;
    let forbidden = ["f32", "f64", "as_f64", "from_f64", "is_f64"];
    for entry in fs::read_dir(&src_dir).expect("read engine-wasm/src") {
        let path = entry.expect("entry").path();
        if path.extension().and_then(|s| s.to_str()) != Some("rs") {
            continue;
        }
        let text = fs::read_to_string(&path).unwrap();
        let lower = text.to_ascii_lowercase();
        for term in &forbidden {
            assert!(
                !lower.contains(term),
                "forbidden token '{term}' found in {}",
                path.display()
            );
        }
        unsafe_blocks += text.matches("unsafe {").count();
    }
    assert_eq!(
        unsafe_blocks, 1,
        "expected exactly 1 unsafe block (slice conversion) in engine-wasm/src"
    );
}

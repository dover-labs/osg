use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::{json, Value as JsonValue};

use osg_engine::rule::ExprKind;
use osg_engine::strict_json::parse_strict_json_value;
use osg_engine::types::{
    add_values, compare_values, equal_values, minmax_values, multiply_values, subtract_values,
    Ratio, RoundingMode, RoundingSpec, Value,
};
use osg_engine::{Engine, EngineError, Rule, SliceBundle};

fn utopia_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/utopia")
}

fn load_engine_from_paths(slice_dir: &Path, jurisdiction_path: &Path) -> Engine {
    let rule_json = fs::read_to_string(slice_dir.join("rule.json")).expect("read rule.json");
    let jur_json = fs::read_to_string(jurisdiction_path).expect("read jurisdiction.json");
    let provs = fs::read_to_string(slice_dir.join("provisions.jsonl")).expect("read provisions");
    let consts = fs::read_to_string(slice_dir.join("constants.jsonl")).expect("read constants");
    let forks = fs::read_to_string(slice_dir.join("forks.jsonl")).expect("read forks");
    let evidence = fs::read_to_string(slice_dir.join("evidence.jsonl")).expect("read evidence");

    let mut version_paths: Vec<PathBuf> = fs::read_dir(slice_dir.join("versions"))
        .expect("read versions dir")
        .map(|e| e.expect("dir entry").path())
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("json"))
        .collect();
    version_paths.sort();
    let version_texts: Vec<String> = version_paths
        .iter()
        .map(|p| fs::read_to_string(p).expect("read version diff"))
        .collect();
    let version_refs: Vec<&str> = version_texts.iter().map(String::as_str).collect();

    Engine::from_texts(
        &rule_json,
        &jur_json,
        &provs,
        &consts,
        &forks,
        &evidence,
        &version_refs,
    )
    .expect("engine loads cleanly")
}

fn load_utopia_engine() -> Engine {
    let dir = utopia_dir();
    let jur = dir.join("jurisdiction.json");
    load_engine_from_paths(&dir, &jur)
}

fn load_utopia_bundle_and_dir() -> (PathBuf, SliceBundle) {
    let dir = utopia_dir();
    let jur = fs::read_to_string(dir.join("jurisdiction.json")).expect("jur");
    let provs = fs::read_to_string(dir.join("provisions.jsonl")).expect("provs");
    let consts = fs::read_to_string(dir.join("constants.jsonl")).expect("consts");
    let forks = fs::read_to_string(dir.join("forks.jsonl")).expect("forks");
    let ev = fs::read_to_string(dir.join("evidence.jsonl")).expect("ev");
    let beta = fs::read_to_string(dir.join("versions/act_beta_2026.json")).expect("beta");
    let gamma = fs::read_to_string(dir.join("versions/act_gamma_2027.json")).expect("gamma");
    let bundle = SliceBundle::from_texts(&jur, &provs, &consts, &forks, &ev, &[&beta, &gamma])
        .expect("utopia bundle");
    (dir, bundle)
}

#[test]
fn test_utopia_rule_constants_exist_and_no_diff_date_constants_used() {
    let engine = load_utopia_engine();
    let referenced = engine.rule.referenced_constants();
    assert!(!referenced.is_empty());

    for cname in &referenced {
        assert!(
            engine.bundle.constants.contains_key(cname),
            "rule.json references unknown constant '{cname}'"
        );
    }

    let diff_carried = engine
        .bundle
        .versions
        .diff_carried_date_constants(&engine.bundle.constant_list);
    for forbidden_date_const in &diff_carried {
        assert!(
            !referenced.contains(forbidden_date_const),
            "rule.json must not use date constant '{forbidden_date_const}' already carried by versions/"
        );
    }
}

#[test]
fn test_utopia_rule_has_zero_legal_number_literals_and_zero_rounding_nodes() {
    let engine = load_utopia_engine();
    assert_eq!(engine.rule.count_rounding_nodes(), 0);

    for root in engine.rule.all_root_exprs() {
        root.walk(&mut |node| {
            if let ExprKind::Literal { value } = &node.kind {
                match value {
                    JsonValue::Bool(_) | JsonValue::Null => {}
                    JsonValue::Number(n) => {
                        let i = n.as_i64().expect("integer literal");
                        assert!(i == 0 || i == 1, "illegal numeric literal: {i}");
                    }
                    JsonValue::String(s) => {
                        assert!(
                            s.chars().next().is_some_and(|c| c.is_ascii_alphabetic()),
                            "literal string must be an identifier key, got '{s}'"
                        );
                    }
                    JsonValue::Array(items) => {
                        for it in items {
                            let s = it.as_str().expect("string list item");
                            assert!(
                                s.chars().next().is_some_and(|c| c.is_ascii_alphabetic()),
                                "literal list item must be an identifier key, got '{s}'"
                            );
                        }
                    }
                    other => panic!("unexpected literal form: {other}"),
                }
            }
            Ok(())
        })
        .expect("walk rule");
    }
}

#[test]
fn test_loader_rejects_legal_numbers_and_dates_as_literals() {
    let (dir, bundle) = load_utopia_bundle_and_dir();
    let base_rule = fs::read_to_string(dir.join("rule.json")).expect("read utopia rule");

    let bad_num = base_rule.replace(r#""value": 0"#, r#""value": 2"#);
    assert!(matches!(
        Rule::parse_and_validate(&bad_num, &bundle),
        Err(EngineError::InvalidRule(_))
    ));

    let bad_date =
        base_rule.replace(r#""value": "act_alpha_original""#, r#""value": "2026-06-01""#);
    assert!(matches!(
        Rule::parse_and_validate(&bad_date, &bundle),
        Err(EngineError::InvalidRule(_))
    ));

    let bad_amt = base_rule.replace(r#""value": "act_alpha_original""#, r#""value": "50000.00""#);
    assert!(matches!(
        Rule::parse_and_validate(&bad_amt, &bundle),
        Err(EngineError::InvalidRule(_))
    ));
}

#[test]
fn test_loader_rejects_cyclic_and_forward_bindings() {
    let (dir, bundle) = load_utopia_bundle_and_dir();

    let cyclic_json = fs::read_to_string(dir.join("rule_cyclic.json")).expect("read cyclic rule");
    let err = Rule::parse_and_validate(&cyclic_json, &bundle).expect_err("must reject cyclic rule");
    assert!(
        matches!(err, EngineError::CyclicOrForwardBinding { .. }),
        "expected CyclicOrForwardBinding, got {err:?}"
    );

    let self_ref = cyclic_json.replace(r#""name": "binding_b""#, r#""name": "binding_a""#);
    let err2 = Rule::parse_and_validate(&self_ref, &bundle).expect_err("must reject self-ref");
    assert!(
        matches!(
            err2,
            EngineError::CyclicOrForwardBinding { .. } | EngineError::InvalidRule(_)
        ),
        "expected CyclicOrForwardBinding or InvalidRule, got {err2:?}"
    );
}

#[test]
fn test_synthetic_utopia_rule_through_library_and_cli() {
    let dir = utopia_dir();
    let jur = dir.join("jurisdiction.json");
    let engine = load_engine_from_paths(&dir, &jur);

    let pre_std = engine
        .evaluate_json_str(
            r#"{"license_tags":["custody","clearing"],"risk_band":"high"}"#,
            "2025-05-01",
            None,
        )
        .expect("pre_std");
    assert_eq!(pre_std["subject"], json!("standard"));
    assert_eq!(pre_std["subject_assumed"], json!(true));
    assert_eq!(pre_std["ghost"], json!(false));
    assert_eq!(pre_std["regime"], json!("act_alpha_original"));
    assert_eq!(pre_std["surcharge_provision_in_effect"], json!(false));
    assert_eq!(
        pre_std["working_answer"]["required_bond_crd"],
        json!("150000.00")
    );
    assert_eq!(pre_std["branch_evaluations"].as_array().unwrap().len(), 2);

    let pre_exempt = engine
        .evaluate_json_str(r#"{"entity_class":"exempt"}"#, "2025-05-01", None)
        .expect("pre_exempt");
    assert_eq!(pre_exempt["subject"], json!("exempt"));
    assert_eq!(pre_exempt["subject_assumed"], json!(false));
    assert_eq!(pre_exempt["ghost"], json!(true));
    assert_eq!(pre_exempt["ghost_reason"], json!("unsupported"));
    assert!(pre_exempt["working_answer"].is_null());

    let post_exempt = engine
        .evaluate_json_str(r#"{"entity_class":"exempt"}"#, "2026-07-01", None)
        .expect("post_exempt");
    assert_eq!(post_exempt["ghost"], json!(false));
    assert_eq!(post_exempt["regime"], json!("act_alpha_amended_by_beta"));
    assert_eq!(post_exempt["surcharge_provision_in_effect"], json!(true));
    assert_eq!(
        post_exempt["working_answer"]["required_bond_crd"],
        json!("110000.00")
    );
    assert_eq!(post_exempt["active_forks"][0]["state"], json!("closed"));
    assert_eq!(post_exempt["active_forks"][0]["support_level"], json!(5));

    let post_revoke = engine
        .evaluate_json_str(r#"{"entity_class":"exempt"}"#, "2027-01-01", None)
        .expect("post_revoke");
    assert_eq!(post_revoke["ghost"], json!(false));
    assert_eq!(post_revoke["surcharge_provision_in_effect"], json!(false));
    assert_eq!(
        post_revoke["working_answer"]["required_bond_crd"],
        json!("100000.00")
    );

    let prop_revoke = engine
        .evaluate_json_str(
            r#"{"entity_class":"exempt"}"#,
            "2026-07-01",
            Some(r#"{"proposal_acts":["act_gamma_2027"]}"#),
        )
        .expect("prop_revoke");
    assert_eq!(prop_revoke["ghost"], json!(true));
    assert_eq!(prop_revoke["ghost_reason"], json!("proposal"));
    assert_eq!(prop_revoke["surcharge_provision_in_effect"], json!(false));
    assert_eq!(
        prop_revoke["computed"]["required_bond_crd"],
        json!("100000.00")
    );

    let unmodeled = engine
        .evaluate_json_str(r#"{"entity_class":"standard"}"#, "2023-12-31", None)
        .expect("unmodeled");
    assert_eq!(unmodeled["ghost"], json!(true));
    assert_eq!(unmodeled["ghost_reason"], json!("unsupported"));
    assert_eq!(unmodeled["regime"], json!("pre_act_alpha"));
    assert!(unmodeled["working_answer"].is_null());

    let bin = env!("CARGO_BIN_EXE_osg-engine");
    let output = Command::new(bin)
        .args([
            "eval",
            "--slice",
            dir.to_str().unwrap(),
            "--jurisdiction",
            jur.to_str().unwrap(),
            "--date",
            "2026-07-01",
            "--facts",
            r#"{"entity_class":"exempt"}"#,
        ])
        .output()
        .expect("run CLI");
    assert!(
        output.status.success(),
        "CLI failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let cli_val: JsonValue =
        serde_json::from_slice(&output.stdout).expect("CLI output is valid JSON");
    assert_eq!(cli_val, post_exempt);
}

#[test]
fn test_utopia_proposal_rules_unknown_noop_and_early() {
    let engine = load_utopia_engine();

    for bad_proposal in [
        r#"{"proposal_acts":["unknown_act_9999"]}"#,
        r#"{"proposal_acts":["act_alpha_2025"]}"#,
        r#"{"proposal_acts":["act_beta_2026","act_alpha_2025"]}"#,
    ] {
        let err = engine
            .evaluate_json_str(r#"{"entity_class":"standard"}"#, "2026-03-15", Some(bad_proposal))
            .expect_err("unknown or unversioned act in proposal_acts must error");
        assert!(
            matches!(err, EngineError::InvalidInput(_)),
            "expected InvalidInput for {bad_proposal}, got {err:?}"
        );
    }

    let base_after = engine
        .evaluate_json_str(r#"{"entity_class":"standard"}"#, "2026-08-01", None)
        .expect("base after");
    let listed_after = engine
        .evaluate_json_str(
            r#"{"entity_class":"standard"}"#,
            "2026-08-01",
            Some(r#"{"proposal_acts":["act_beta_2026"]}"#),
        )
        .expect("listed after");
    assert_eq!(listed_after, base_after);
    assert_eq!(listed_after["ghost"], json!(false));

    let early_prop = engine
        .evaluate_json_str(
            r#"{"entity_class":"standard","license_tags":["custody"]}"#,
            "2026-03-15",
            Some(r#"{"proposal_acts":["act_beta_2026"]}"#),
        )
        .expect("early proposal");
    assert_eq!(early_prop["ghost"], json!(true));
    assert_eq!(early_prop["ghost_reason"], json!("proposal"));
    assert!(early_prop["working_answer"].is_null());
    assert_eq!(early_prop["computed"]["required_bond_crd"], json!("135000.00"));
    assert_eq!(early_prop["surcharge_provision_in_effect"], json!(true));
}

#[test]
fn test_amount_unit_mismatch_is_error() {
    let a = Value::Amount {
        minor: 10_000,
        unit: "CRD".to_string(),
    };
    let b = Value::Amount {
        minor: 10_000,
        unit: "GLD".to_string(),
    };
    let c = Value::Amount {
        minor: 5_000,
        unit: "CRD".to_string(),
    };

    assert!(matches!(
        add_values(&[a.clone(), b.clone()]),
        Err(EngineError::UnitMismatch { .. })
    ));
    assert!(matches!(
        subtract_values(&a, &b),
        Err(EngineError::UnitMismatch { .. })
    ));
    assert!(matches!(
        minmax_values(&[a.clone(), b.clone()], true),
        Err(EngineError::UnitMismatch { .. })
    ));
    assert!(matches!(
        compare_values(&a, &b),
        Err(EngineError::UnitMismatch { .. })
    ));
    assert!(matches!(
        equal_values(&a, &b),
        Err(EngineError::UnitMismatch { .. })
    ));

    assert_eq!(
        add_values(&[a.clone(), c]).unwrap(),
        Value::Amount {
            minor: 15_000,
            unit: "CRD".to_string()
        }
    );
    assert_eq!(add_values(&[a.clone(), Value::Int(0)]).unwrap(), a);
}

#[test]
fn test_no_silent_rounding_and_explicit_rounding_mode() {
    let amt = Value::Amount {
        minor: 10_000,
        unit: "CRD".to_string(),
    };
    let third = Value::Ratio(Ratio::new(1, 3).unwrap());
    let two_thirds = Value::Ratio(Ratio::new(2, 3).unwrap());

    assert!(matches!(
        multiply_values(&amt, &third, None),
        Err(EngineError::NonExactDivision { .. })
    ));

    let spec_half = RoundingSpec {
        mode: RoundingMode::HalfUp,
        address: "act_alpha_2025:art.3".to_string(),
    };
    assert_eq!(
        multiply_values(&amt, &third, Some(&spec_half)).unwrap(),
        Value::Amount {
            minor: 3_333,
            unit: "CRD".to_string()
        }
    );
    assert_eq!(
        multiply_values(&amt, &two_thirds, Some(&spec_half)).unwrap(),
        Value::Amount {
            minor: 6_667,
            unit: "CRD".to_string()
        }
    );

    let spec_ceil = RoundingSpec {
        mode: RoundingMode::Ceiling,
        address: "act_alpha_2025:art.3".to_string(),
    };
    assert_eq!(
        multiply_values(&amt, &third, Some(&spec_ceil)).unwrap(),
        Value::Amount {
            minor: 3_334,
            unit: "CRD".to_string()
        }
    );
}

#[test]
fn test_non_integer_json_number_rejected_everywhere() {
    for bad in [
        r#"{"x": 1.5}"#,
        r#"{"x": 1.0}"#,
        r#"{"x": 0.80}"#,
        r#"{"x": 1e3}"#,
        r#"{"x": -2.5E-1}"#,
    ] {
        assert!(
            matches!(
                parse_strict_json_value(bad),
                Err(EngineError::NonIntegerJsonNumber(_))
            ),
            "expected NonIntegerJsonNumber for {bad}"
        );
    }

    assert!(parse_strict_json_value(r#"{"amt": "100000.00", "ratio": "0.50", "n": 1}"#).is_ok());

    let engine = load_utopia_engine();
    let err = engine
        .evaluate_json_str(
            "{}",
            "2026-03-15",
            Some(r#"{"constants":{"tier_discount_ratio": 0.5}}"#),
        )
        .expect_err("float override must fail");
    assert!(matches!(err, EngineError::NonIntegerJsonNumber(_)));
}

#[test]
fn test_unknown_operator_unknown_key_and_format_version_rejected() {
    let (dir, bundle) = load_utopia_bundle_and_dir();
    let base_rule = fs::read_to_string(dir.join("rule.json")).expect("read utopia rule");

    let bad_op = base_rule.replace(r#""op": "in_effect""#, r#""op": "proposal_active""#);
    assert!(Rule::parse_and_validate(&bad_op, &bundle).is_err());

    let bad_key = base_rule.replacen(
        r#""format_version": "0.1","#,
        r#""format_version": "0.1", "extra_unknown_key": true,"#,
        1,
    );
    assert!(Rule::parse_and_validate(&bad_key, &bundle).is_err());

    let bad_ver = base_rule.replacen(r#""format_version": "0.1""#, r#""format_version": "9.9""#, 1);
    assert!(matches!(
        Rule::parse_and_validate(&bad_ver, &bundle),
        Err(EngineError::InvalidRule(_))
    ));
}

#[test]
fn test_every_engine_source_file_is_float_free_and_lib_io_free() {
    let src_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut rs_files = Vec::new();
    for entry in fs::read_dir(&src_dir).expect("read engine/src") {
        let path = entry.expect("entry").path();
        if path.extension().and_then(|s| s.to_str()) == Some("rs") {
            rs_files.push(path);
        }
    }
    rs_files.sort();
    assert!(rs_files.len() >= 8, "expected modular engine source files");

    let forbidden_substrings = ["f32", "f64", "as_f64", "from_f64", "is_f64"];
    let forbidden_lib_io = [
        "std::fs",
        "std::io",
        "std::net",
        "std::path",
        "std::process",
        "std::env",
    ];

    for path in &rs_files {
        let fname = path.file_name().unwrap().to_str().unwrap();
        let text = fs::read_to_string(path).expect("read rs file");
        let lower = text.to_ascii_lowercase();

        for term in &forbidden_substrings {
            assert!(
                !lower.contains(term),
                "forbidden token '{term}' found in engine/src/{fname}"
            );
        }

        if fname != "main.rs" {
            for io_tok in &forbidden_lib_io {
                assert!(
                    !text.contains(io_tok),
                    "library file engine/src/{fname} must not perform I/O ({io_tok})"
                );
            }
        }
    }
}

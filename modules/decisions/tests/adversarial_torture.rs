// SPDX-License-Identifier: Apache-2.0
//! Adversarial torture, boundary, permutation-invariance, and closed-loop
//! Module 02 -> Module 01 feedback test suite for OSG Modules 01-04.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use ciborium::value::{Integer, Value as Cbor};
use envelope_jev::asic::{encode_cert_chain_der, ATTESTATION_TYPE as TYPE_HARDWIRED_ASIC};
use osg_assurance::{verify_single_attestation, AttestationStatus};
const TYPE_AWS_NITRO: &str = "aws-nitro/1";
use osg_assurance::env_tlog::{
    inclusion_proof, leaf_hash, node_hash, tree_hash, verify_inclusion, VKey,
    ALG_COSIGNATURE_V1, ALG_ED25519,
};
use osg_assurance::{build_signed_checkpoint, verify_tlog_entry};
use osg_assurance::{
    b64_decode_strict, b64_encode, canonical_json, domain_digest, hex_encode, pubkey_hex, parse_strict_json,
    parse_utc_timestamp, sha256_bytes, sha256_hex, sig_message, verify_notarization, AnchorEntry,
    AssurancePolicy, AttestationEntry, AttestationPolicy, CosignatureEntry, CosignerPolicy,
    KeyResolver, LogPolicy, Notarization, PublicKey, SecretKey, SignatureObj,
    DOMAIN_COSIGNATURE, DOMAIN_ENCLAVE, DOMAIN_SIG, MAX_JSON_DEPTH, MAX_SAFE_INT,
};
use osg_decisions::{
    evaluate_auto_judgment, AppealRecord, AuthoritySpec, AutoJudgmentAttachment,
    AutoJudgmentConfig, AutoJudgmentRequest, BeaconRoundRecord, BeaconSpec, BundleDocument,
    BundleFiles, BundleVersionEntry, CaseRecord, ChallengeRecord, Charter, CharterLevel,
    CourtOrderRecord, DecisionLedger, DecisionRecord, DeviationSpec, GenesisRecord,
    JudgmentPanelConfig, LedgerEntry, ModelRunItem, OperatorSpec, OutcomeSpace, PanelRunRecord,
    PartyRecord, PinnedModel, SilenceRule,
};
use osg_decisions_wasm::{
    handle_evaluate_auto_judgment, handle_replay_decision_ledger, handle_verify_notarization,
    handle_verify_portal_facts,
};
use osg_portals::{
    verify_portal_facts, FactRevocation, Portal, PortalError, PortalFact, PortalVerifyRequest,
    PublisherSpec,
};
use p384::ecdsa::signature::Signer as P384Signer;
use p384::ecdsa::SigningKey as P384SigningKey;
use serde_json::{json, Value};

fn sk(label: &str) -> SecretKey {
    SecretKey::from_seed(&sha256_bytes(label.as_bytes()))
}

fn der_len(len: usize) -> Vec<u8> {
    if len < 0x80 {
        vec![len as u8]
    } else if len <= 0xff {
        vec![0x81, len as u8]
    } else {
        vec![0x82, (len >> 8) as u8, len as u8]
    }
}

fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    out.extend_from_slice(&der_len(body.len()));
    out.extend_from_slice(body);
    out
}

fn der_seq(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut body = Vec::new();
    for p in parts {
        body.extend_from_slice(p);
    }
    der_tlv(0x30, &body)
}

fn der_oid(arcs: &[u32]) -> Vec<u8> {
    let mut body = vec![(arcs[0] * 40 + arcs[1]) as u8];
    for &arc in &arcs[2..] {
        let mut tmp = Vec::new();
        let mut v = arc;
        tmp.push((v & 0x7f) as u8);
        v >>= 7;
        while v > 0 {
            tmp.push(((v & 0x7f) as u8) | 0x80);
            v >>= 7;
        }
        tmp.reverse();
        body.extend_from_slice(&tmp);
    }
    der_tlv(0x06, &body)
}

fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(1 + bytes.len());
    body.push(0x00);
    body.extend_from_slice(bytes);
    der_tlv(0x03, &body)
}

fn der_name_cn(cn: &str) -> Vec<u8> {
    let attr = der_seq(&[der_oid(&[2, 5, 4, 3]), der_tlv(0x0c, cn.as_bytes())]);
    let rdn = der_tlv(0x31, &attr);
    der_seq(&[rdn])
}

fn der_validity(not_before: &str, not_after: &str) -> Vec<u8> {
    der_seq(&[
        der_tlv(0x17, not_before.as_bytes()),
        der_tlv(0x17, not_after.as_bytes()),
    ])
}

fn der_ext(oid: &[u32], critical: bool, val: &[u8]) -> Vec<u8> {
    let mut parts = vec![der_oid(oid)];
    if critical {
        parts.push(der_tlv(0x01, &[0xff]));
    }
    parts.push(der_tlv(0x04, val));
    der_seq(&parts)
}

fn der_key_usage_ext(is_ca: bool) -> Vec<u8> {
    let bits = if is_ca {
        vec![0x03, 0x02, 0x02, 0x04]
    } else {
        vec![0x03, 0x02, 0x07, 0x80]
    };
    der_ext(&[2, 5, 29, 15], true, &bits)
}

fn der_basic_constraints(is_ca: bool, path_len: Option<u8>) -> Vec<u8> {
    let mut items = Vec::new();
    if is_ca {
        items.push(der_tlv(0x01, &[0xff]));
    }
    if let Some(pl) = path_len {
        items.push(der_tlv(0x02, &[pl]));
    }
    der_ext(&[2, 5, 29, 19], true, &der_seq(&items))
}

struct Ed25519CertSpec<'a> {
    serial: u8,
    issuer_cn: &'a str,
    subject_cn: &'a str,
    subject_pk: &'a [u8; 32],
    issuer_sk: &'a SecretKey,
    is_ca: bool,
    leaf_path_len: Option<u8>,
    not_before: &'a str,
    not_after: &'a str,
    extra_exts: Vec<Vec<u8>>,
}

fn build_ed25519_cert_window(spec: Ed25519CertSpec<'_>) -> Vec<u8> {
    let alg = der_seq(&[der_oid(&[1, 3, 101, 112])]);
    let spki = der_seq(&[alg.clone(), der_bit_string(spec.subject_pk)]);
    let mut exts = vec![der_key_usage_ext(spec.is_ca)];
    if spec.is_ca || spec.leaf_path_len.is_some() {
        exts.push(der_basic_constraints(spec.is_ca, spec.leaf_path_len));
    }
    exts.extend(spec.extra_exts);
    let tbs = der_seq(&[
        der_tlv(0xa0, &der_tlv(0x02, &[2])),
        der_tlv(0x02, &[spec.serial]),
        alg.clone(),
        der_name_cn(spec.issuer_cn),
        der_validity(spec.not_before, spec.not_after),
        der_name_cn(spec.subject_cn),
        spki,
        der_tlv(0xa3, &der_seq(&exts)),
    ]);
    let sig = spec.issuer_sk.sign_raw(&tbs);
    der_seq(&[tbs, alg, der_bit_string(&sig)])
}

fn build_p384_cert_window(
    serial: u8,
    issuer_cn: &str,
    subject_cn: &str,
    subject_vk: &p384::ecdsa::VerifyingKey,
    issuer_sk: &P384SigningKey,
    is_ca: bool,
    window: (&str, &str),
) -> Vec<u8> {
    let (not_before, not_after) = window;
    let sig_alg = der_seq(&[der_oid(&[1, 2, 840, 10045, 4, 3, 3])]);
    let spki_alg = der_seq(&[
        der_oid(&[1, 2, 840, 10045, 2, 1]),
        der_oid(&[1, 3, 132, 0, 34]),
    ]);
    let sec1 = subject_vk.to_encoded_point(false);
    let spki = der_seq(&[spki_alg, der_bit_string(sec1.as_bytes())]);
    let mut exts = vec![der_key_usage_ext(is_ca)];
    if is_ca {
        exts.push(der_basic_constraints(true, None));
    }
    let tbs = der_seq(&[
        der_tlv(0xa0, &der_tlv(0x02, &[2])),
        der_tlv(0x02, &[serial]),
        sig_alg.clone(),
        der_name_cn(issuer_cn),
        der_validity(not_before, not_after),
        der_name_cn(subject_cn),
        spki,
        der_tlv(0xa3, &der_seq(&exts)),
    ]);
    let sig: p384::ecdsa::DerSignature = issuer_sk.sign(&tbs);
    der_seq(&[tbs, sig_alg, der_bit_string(sig.as_bytes())])
}

fn build_nitro_cose(
    root_der: &[u8],
    leaf_der: &[u8],
    leaf_sk: &P384SigningKey,
    timestamp_ms: u64,
    pcrs: Vec<(u8, Vec<u8>)>,
    user_data: Option<Vec<u8>>,
    public_key: Option<Vec<u8>>,
) -> String {
    let mut pcr_entries = Vec::new();
    for (idx, val) in pcrs {
        pcr_entries.push((Cbor::Integer(Integer::from(idx)), Cbor::Bytes(val)));
    }
    let mut doc_entries = vec![
        (Cbor::Text("module_id".into()), Cbor::Text("i-utopia-enclave".into())),
        (Cbor::Text("digest".into()), Cbor::Text("SHA384".into())),
        (Cbor::Text("timestamp".into()), Cbor::Integer(Integer::from(timestamp_ms))),
        (Cbor::Text("pcrs".into()), Cbor::Map(pcr_entries)),
        (Cbor::Text("certificate".into()), Cbor::Bytes(leaf_der.to_vec())),
        (
            Cbor::Text("cabundle".into()),
            Cbor::Array(vec![Cbor::Bytes(root_der.to_vec())]),
        ),
    ];
    if let Some(ud) = user_data {
        doc_entries.push((Cbor::Text("user_data".into()), Cbor::Bytes(ud)));
    }
    if let Some(pk) = public_key {
        doc_entries.push((Cbor::Text("public_key".into()), Cbor::Bytes(pk)));
    }
    let mut payload = Vec::new();
    ciborium::ser::into_writer(&Cbor::Map(doc_entries), &mut payload).unwrap();

    let mut protected = Vec::new();
    ciborium::ser::into_writer(
        &Cbor::Map(vec![(
            Cbor::Integer(Integer::from(1)),
            Cbor::Integer(Integer::from(-35)),
        )]),
        &mut protected,
    )
    .unwrap();

    let sig_struct = Cbor::Array(vec![
        Cbor::Text("Signature1".into()),
        Cbor::Bytes(protected.clone()),
        Cbor::Bytes(Vec::new()),
        Cbor::Bytes(payload.clone()),
    ]);
    let mut to_sign = Vec::new();
    ciborium::ser::into_writer(&sig_struct, &mut to_sign).unwrap();
    let sig: p384::ecdsa::Signature = leaf_sk.sign(&to_sign);

    let cose = Cbor::Tag(
        18,
        Box::new(Cbor::Array(vec![
            Cbor::Bytes(protected),
            Cbor::Map(vec![]),
            Cbor::Bytes(payload),
            Cbor::Bytes(sig.to_bytes().to_vec()),
        ])),
    );
    let mut out = Vec::new();
    ciborium::ser::into_writer(&cose, &mut out).unwrap();
    b64_encode(&out)
}

fn load_utopia_bundle() -> BundleDocument {
    let base = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("engine")
        .join("tests")
        .join("fixtures")
        .join("utopia");
    let read_lf = |p: PathBuf| fs::read_to_string(p).unwrap().replace("\r\n", "\n");
    let mut versions = Vec::new();
    for entry in fs::read_dir(base.join("versions")).unwrap() {
        let e = entry.unwrap();
        let name = e.file_name().to_string_lossy().to_string();
        if name.ends_with(".json") {
            versions.push(BundleVersionEntry {
                name,
                content: read_lf(e.path()),
            });
        }
    }
    versions.sort_by(|a, b| a.name.cmp(&b.name));
    let mut doc = BundleDocument {
        bundle_format_version: "0.1".into(),
        sha256: String::new(),
        files: BundleFiles {
            jurisdiction_json: read_lf(base.join("jurisdiction.json")),
            rule_json: read_lf(base.join("rule.json")),
            constants_jsonl: read_lf(base.join("constants.jsonl")),
            forks_jsonl: read_lf(base.join("forks.jsonl")),
            evidence_jsonl: read_lf(base.join("evidence.jsonl")),
            provisions_jsonl: read_lf(base.join("provisions.jsonl")),
            versions,
        },
    };
    doc.sha256 = doc.compute_sha256();
    doc
}

fn sign_obj_without(mut val: Value, kind: &str, drop_fields: &[&str], signers: &[&SecretKey]) -> Value {
    let mut unsigned = val.clone();
    let uobj = unsigned.as_object_mut().unwrap();
    for f in drop_fields {
        uobj.remove(*f);
    }
    let id = domain_digest("osg", kind, &unsigned).unwrap();
    let sigs: Vec<SignatureObj> = signers
        .iter()
        .map(|s| SignatureObj::sign(s, "osg", DOMAIN_SIG, &id))
        .collect();
    let obj = val.as_object_mut().unwrap();
    if drop_fields.contains(&"sig_set") {
        obj.insert("sig_set".into(), serde_json::to_value(sigs).unwrap());
    } else if drop_fields.contains(&"sig") {
        obj.insert("sig".into(), serde_json::to_value(&sigs[0]).unwrap());
    }
    val
}

#[test]
fn torture_01_strict_json_and_canonical_dos_boundaries() {
    // 1. Nesting depth cap: depth 32 passes; depth MAX_JSON_DEPTH + 1 fails in both parser & canonicalizer.
    let mut ok_nested = String::new();
    for _ in 0..32 {
        ok_nested.push('[');
    }
    ok_nested.push('1');
    for _ in 0..32 {
        ok_nested.push(']');
    }
    let parsed_ok = parse_strict_json(&ok_nested).unwrap();
    assert_eq!(canonical_json(&parsed_ok).unwrap(), ok_nested.as_bytes());

    let mut deep = String::new();
    for _ in 0..=(MAX_JSON_DEPTH + 1) {
        deep.push('[');
    }
    deep.push('1');
    for _ in 0..=(MAX_JSON_DEPTH + 1) {
        deep.push(']');
    }
    assert!(parse_strict_json(&deep).is_err(), "deep array must fail parse_strict_json");

    let mut deep_val = Value::from(1);
    for _ in 0..=(MAX_JSON_DEPTH + 1) {
        deep_val = Value::Array(vec![deep_val]);
    }
    assert!(canonical_json(&deep_val).is_err(), "deep value must fail canonical_json");

    // 2. Reject BOM, floats, exponents, -0, out-of-range ints, duplicate nested keys, non-ASCII keys, trailing tokens.
    let bad_inputs = [
        "\u{feff}{}",
        "{\"x\": -0}",
        "{\"x\": 1.0}",
        "{\"x\": 1e0}",
        "{\"x\": 1E5}",
        "{\"x\": 9007199254740992}",
        "{\"x\": -9007199254740992}",
        "{\"a\": {\"k\": 1, \"k\": 2}}",
        "{\"caf\u{e9}\": 1}",
        "{}{}",
        "{\"x\": 01}",
    ];
    for raw in bad_inputs {
        assert!(parse_strict_json(raw).is_err(), "must reject strict JSON: {raw}");
    }

    // 3. Exact MAX_SAFE_INT boundaries accepted & canonicalized with sorted keys.
    let edge = format!("{{\"b\": {}, \"a\": {}}}", -MAX_SAFE_INT, MAX_SAFE_INT);
    let v = parse_strict_json(&edge).unwrap();
    assert_eq!(
        canonical_json(&v).unwrap(),
        format!("{{\"a\":{},\"b\":{}}}", MAX_SAFE_INT, -MAX_SAFE_INT).as_bytes()
    );
}

#[test]
fn torture_02_ed25519_and_policy_validation_adversarial() {
    // 1. Reject small-order Ed25519 torsion points (identity and order-2/4/8 points).
    let identity = [
        1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0,
    ];
    assert!(PublicKey::from_bytes(&identity).is_none());
    let order_two = [
        0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ];
    assert!(PublicKey::from_bytes(&order_two).is_none());

    // Non-canonical Y >= p (2^255 - 19 = 0x7fff...ffed -> 0x7fff...ffee is >= p).
    let mut non_canon_y = [0xffu8; 32];
    non_canon_y[0] = 0xee;
    non_canon_y[31] = 0x7f;
    assert!(PublicKey::from_bytes(&non_canon_y).is_none());

    // 2. Malleated Ed25519 signature (S >= L) must fail strict verify.
    let signer = sk("torture/ed25519-signer");
    let pk = signer.public();
    let msg = b"strict-verify-test";
    let mut sig = signer.sign_raw(msg);
    assert!(pk.verify(msg, &sig));
    // Add Ed25519 group order L to S (little-endian) to force S >= L.
    const L: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x10,
    ];
    let mut carry = 0u16;
    for i in 0..32 {
        let sum = u16::from(sig[32 + i]) + u16::from(L[i]) + carry;
        sig[32 + i] = (sum & 0xff) as u8;
        carry = sum >> 8;
    }
    assert!(!pk.verify(msg, &sig), "malleated S >= L signature must be rejected");

    // 3. Non-canonical base64 padding rejected.
    assert!(b64_decode_strict("AA==").is_some());
    assert!(b64_decode_strict("AB==").is_none());

    // 4. Exhaustive AssurancePolicy::validate() rejections.
    let log_sk = sk("torture/log");
    let wit1_sk = sk("torture/wit1");
    let cosig_sk = sk("torture/cosig");
    let base_policy = AssurancePolicy {
        schema: "osg.assurance-policy/1".into(),
        policy_id: "pol-1".into(),
        min_level: Some(2),
        require: vec!["signed".into(), "anchored".into()],
        logs: vec![LogPolicy {
            log_type: "envelope-log".into(),
            id: "log.utopia.invalid".into(),
            log_key: VKey::new("log.utopia.invalid", ALG_ED25519, log_sk.public()).encode(),
            witnesses: vec![VKey::new("wit1.utopia.invalid", ALG_COSIGNATURE_V1, wit1_sk.public()).encode()],
            witness_threshold: 1,
        }],
        log_threshold: 1,
        attestations: vec![AttestationPolicy {
            att_type: TYPE_AWS_NITRO.into(),
            measurements: vec!["nitro:sha384:aa:bb:cc".into()],
            max_age_seconds: 600,
            trusted_roots_b64: vec![],
        }],
        cosigners: CosignerPolicy {
            keys: vec![pubkey_hex(&cosig_sk.public())],
            threshold: 1,
        },
        allowed_engine_digests: vec![],
        allowed_bundle_digests: vec![],
        allowed_model_digests: vec![],
            accepted_chains: vec![],
            require_cem_hardware_attested: false,
    };
    assert!(base_policy.validate().is_ok());

    let mut bad = base_policy.clone();
    bad.policy_id = "   ".into();
    assert!(bad.validate().is_err());

    let mut bad = base_policy.clone();
    bad.require.push("signed".into());
    assert!(bad.validate().is_err());

    let mut bad = base_policy.clone();
    bad.logs[0].log_key = VKey::new("log.utopia.invalid", ALG_COSIGNATURE_V1, log_sk.public()).encode();
    assert!(bad.validate().is_err());

    let mut bad = base_policy.clone();
    let dup_w = bad.logs[0].witnesses[0].clone();
    bad.logs[0].witnesses.push(dup_w);
    assert!(bad.validate().is_err());

    let mut bad = base_policy.clone();
    bad.attestations[0].max_age_seconds = -1;
    assert!(bad.validate().is_err());

    let mut bad = base_policy.clone();
    bad.attestations[0].measurements.clear();
    assert!(bad.validate().is_err());

    let mut bad = base_policy.clone();
    bad.cosigners.keys.push(pubkey_hex(&cosig_sk.public()));
    assert!(bad.validate().is_err());

    // 5. Duplicate cosigner key_id in notarization fails cleanly.
    let sub_id = format!("sha256:{}", sha256_hex(b"dup-cosig"));
    let mut resolver = KeyResolver::default();
    resolver.insert(signer.public());
    let cs_sig = b64_encode(&cosig_sk.sign_raw(&sig_message("envelope", DOMAIN_COSIGNATURE, &sub_id)));
    let dup_notar = Notarization {
        schema: "osg.notarization/1".into(),
        subject_id: sub_id.clone(),
        subject_kind: "receipt".into(),
        notarized_at: "2026-07-01T12:00:00Z".into(),
        signers: vec![SignatureObj::sign(&signer, "osg", DOMAIN_SIG, &sub_id)],
        stack: None,
        anchors: vec![],
        attestations: vec![],
        cosignatures: vec![
            CosignatureEntry {
                schema: "envelope.cosignature/1".into(),
                subject: sub_id.clone(),
                key_id: cosig_sk.public().key_id(),
                value: cs_sig.clone(),
            },
            CosignatureEntry {
                schema: "envelope.cosignature/1".into(),
                subject: sub_id,
                key_id: cosig_sk.public().key_id(),
                value: cs_sig,
            },
        ],
            chain_anchors: vec![],
    };
    let mut p0 = base_policy;
    p0.min_level = Some(0);
    p0.require = vec!["signed".into()];
    let rep = verify_notarization(&dup_notar, &p0, &resolver, None);
    assert!(rep.failures.iter().any(|f| f.contains("duplicate cosigner")));
}

#[test]
fn torture_03_rfc6962_tlog_and_c2sp_witness_attacks() {
    // 1. Exhaustive RFC 6962 Merkle proof sweep for tree sizes 1..=17 across every leaf.
    for size in 1usize..=17 {
        let leaves: Vec<[u8; 32]> = (0..size)
            .map(|i| leaf_hash(format!("sha256:leaf-{i}").as_bytes()))
            .collect();
        let root = tree_hash(&leaves);
        for (idx, leaf) in leaves.iter().enumerate() {
            let proof = inclusion_proof(&leaves, idx);
            assert!(
                verify_inclusion(leaf, idx as u64, size as u64, &proof, &root),
                "valid inclusion failed for size={size}, idx={idx}"
            );
            // Tamper with each sibling hash -> MUST fail.
            for pos in 0..proof.len() {
                let mut bad_proof = proof.clone();
                bad_proof[pos][0] ^= 0x01;
                assert!(!verify_inclusion(leaf, idx as u64, size as u64, &bad_proof, &root));
            }
            // Extra trailing sibling -> MUST fail.
            let mut extra = proof.clone();
            extra.push([0u8; 32]);
            assert!(!verify_inclusion(leaf, idx as u64, size as u64, &extra, &root));
        }
        // Out of range leaf_index == size and tree_size == 0 -> MUST fail.
        assert!(!verify_inclusion(&leaves[0], size as u64, size as u64, &[], &root));
        assert!(!verify_inclusion(&leaves[0], 0, 0, &[], &root));
    }

    // 2. Second-preimage protection: leaf_hash(left||right) != node_hash(left, right).
    let a = leaf_hash(b"A");
    let b = leaf_hash(b"B");
    let mut concat = Vec::with_capacity(64);
    concat.extend_from_slice(&a);
    concat.extend_from_slice(&b);
    assert_ne!(leaf_hash(&concat), node_hash(&a, &b));

    // 3. Duplicate witness line CANNOT spoof witness_threshold = 2.
    let log_sk = sk("torture/tlog-log");
    let wit1_sk = sk("torture/tlog-wit1");
    let wit2_sk = sk("torture/tlog-wit2");
    let sub = format!("sha256:{}", sha256_hex(b"merkle-target"));
    let leaves = vec![leaf_hash(sub.as_bytes()), leaf_hash(b"other")];
    let root = tree_hash(&leaves);
    let proof: Vec<String> = inclusion_proof(&leaves, 0).iter().map(|h| hex_encode(h)).collect();

    let log_policy = LogPolicy {
        log_type: "envelope-log".into(),
        id: "log.utopia.invalid".into(),
        log_key: VKey::new("log.utopia.invalid", ALG_ED25519, log_sk.public()).encode(),
        witnesses: vec![
            VKey::new("wit1.utopia.invalid", ALG_COSIGNATURE_V1, wit1_sk.public()).encode(),
            VKey::new("wit2.utopia.invalid", ALG_COSIGNATURE_V1, wit2_sk.public()).encode(),
        ],
        witness_threshold: 2,
    };

    let dup_cp = build_signed_checkpoint("log.utopia.invalid", 2, &root, &log_sk,
        &[
            ("wit1.utopia.invalid", &wit1_sk, 1_782_907_205),
            ("wit1.utopia.invalid", &wit1_sk, 1_782_907_206),
        ],
    );
    let anchor = AnchorEntry {
        log_type: "envelope-log".into(),
        log_id: "log.utopia.invalid".into(),
        checkpoint: dup_cp,
        leaf_index: 0,
        tree_size: 2,
        inclusion_proof: proof.clone(),
    };
    assert!(
        verify_tlog_entry(&anchor, &log_policy, &sub).is_err(),
        "duplicate witness must not meet threshold=2"
    );

    // Valid 2 distinct witnesses pass.
    let ok_cp = build_signed_checkpoint("log.utopia.invalid", 2, &root, &log_sk,
        &[
            ("wit1.utopia.invalid", &wit1_sk, 1_782_907_205),
            ("wit2.utopia.invalid", &wit2_sk, 1_782_907_210),
        ],
    );
    let ok_anchor = AnchorEntry {
        checkpoint: ok_cp,
        ..anchor
    };
    let verified = verify_tlog_entry(&ok_anchor, &log_policy, &sub).unwrap();
    assert_eq!(verified.0, 1_782_907_210);
    assert_eq!(verified.1, 2);
}

#[test]
fn torture_04_nitro_and_hardwired_asic_certificate_torture() {
    let sub_id = format!("sha256:{}", sha256_hex(b"hw-torture-subject"));
    let t_valid = parse_utc_timestamp("2026-07-01T12:00:00Z").unwrap();

    // --- AWS Nitro boundaries ---
    let root_p384 = P384SigningKey::from_bytes(&[0x31u8; 48].into()).unwrap();
    let leaf_p384 = P384SigningKey::from_bytes(&[0x32u8; 48].into()).unwrap();
    let wrong_root_p384 = P384SigningKey::from_bytes(&[0x33u8; 48].into()).unwrap();
    let root_der = build_p384_cert_window(
        1,
        "Nitro Root",
        "Nitro Root",
        root_p384.verifying_key(),
        &root_p384,
        true,
        ("240101000000Z", "300101000000Z"),
    );
    let leaf_der = build_p384_cert_window(
        2,
        "Nitro Root",
        "Nitro Leaf",
        leaf_p384.verifying_key(),
        &root_p384,
        false,
        ("260701000000Z", "260702000000Z"),
    );
    let pcr0 = vec![0x11u8; 48];
    let pcr1 = vec![0x22u8; 48];
    let pcr2 = vec![0x33u8; 48];

    // Missing PCR2 -> Invalid.
    let ev_no_pcr2 = build_nitro_cose(
        &root_der,
        &leaf_der,
        &leaf_p384,
        (t_valid as u64) * 1000,
        vec![(0, pcr0.clone()), (1, pcr1.clone())],
        Some(sub_id.as_bytes().to_vec()),
        None,
    );
    let rec_no_pcr2 = AttestationEntry {
        schema: "envelope.attestation/1".into(),
        att_type: TYPE_AWS_NITRO.into(),
        subject: sub_id.clone(),
        binding: "report-data".into(),
        evidence: ev_no_pcr2,
        enclave_sig: None,
    };
    assert!(matches!(
        verify_single_attestation(&rec_no_pcr2, std::slice::from_ref(&root_der), None, t_valid),
        AttestationStatus::Invalid(_)
    ));

    // Wrong root pin -> Invalid.
    let wrong_root_der = build_p384_cert_window(
        9,
        "Other Root",
        "Other Root",
        wrong_root_p384.verifying_key(),
        &wrong_root_p384,
        true,
        ("240101000000Z", "300101000000Z"),
    );
    let ev_good = build_nitro_cose(
        &root_der,
        &leaf_der,
        &leaf_p384,
        (t_valid as u64) * 1000,
        vec![(0, pcr0.clone()), (1, pcr1.clone()), (2, pcr2.clone())],
        Some(sub_id.as_bytes().to_vec()),
        None,
    );
    let rec_good = AttestationEntry {
        schema: "envelope.attestation/1".into(),
        att_type: TYPE_AWS_NITRO.into(),
        subject: sub_id.clone(),
        binding: "report-data".into(),
        evidence: ev_good,
        enclave_sig: None,
    };
    assert!(matches!(
        verify_single_attestation(&rec_good, std::slice::from_ref(&root_der), None, t_valid),
        AttestationStatus::Verified { .. }
    ));
    assert!(matches!(
        verify_single_attestation(&rec_good, std::slice::from_ref(&wrong_root_der), None, t_valid),
        AttestationStatus::Invalid(_)
    ));

    // Expired leaf (timestamp after not_after) -> Invalid.
    let t_expired = parse_utc_timestamp("2026-07-02T00:00:01Z").unwrap();
    let ev_expired = build_nitro_cose(
        &root_der,
        &leaf_der,
        &leaf_p384,
        (t_expired as u64) * 1000,
        vec![(0, pcr0), (1, pcr1), (2, pcr2)],
        Some(sub_id.as_bytes().to_vec()),
        None,
    );
    let rec_exp = AttestationEntry {
        evidence: ev_expired,
        ..rec_good.clone()
    };
    assert!(matches!(
        verify_single_attestation(&rec_exp, std::slice::from_ref(&root_der), None, t_expired),
        AttestationStatus::Invalid(_)
    ));

    // --- TypeSafe Jev hardwired-asic/1 boundaries ---
    let ca_sk = sk("torture/asic-ca");
    let dev_sk = sk("torture/asic-dev");
    let mask = sha256_bytes(b"torture-mask");
    let ca_der = build_ed25519_cert_window(Ed25519CertSpec {
        serial: 1,
        issuer_cn: "Foundry CA",
        subject_cn: "Foundry CA",
        subject_pk: ca_sk.public().raw(),
        issuer_sk: &ca_sk,
        is_ca: true,
        leaf_path_len: None,
        not_before: "260101000000Z",
        not_after: "270101000000Z",
        extra_exts: vec![],
    });
    let make_asic_rec = |leaf_der: &[u8]| {
        let es = b64_encode(&dev_sk.sign_raw(&sig_message("envelope", DOMAIN_ENCLAVE, &sub_id)));
        AttestationEntry {
            schema: "envelope.attestation/1".into(),
            att_type: TYPE_HARDWIRED_ASIC.into(),
            subject: sub_id.clone(),
            binding: "enclave-key".into(),
            evidence: b64_encode(&encode_cert_chain_der(&[&ca_der, leaf_der])),
            enclave_sig: Some(es),
        }
    };

    // Exact cert validity boundaries: not_before = 2026-07-01T00:00:00Z, not_after = 2026-07-02T00:00:00Z.
    let valid_leaf = build_ed25519_cert_window(Ed25519CertSpec {
        serial: 2,
        issuer_cn: "Foundry CA",
        subject_cn: "Device 1",
        subject_pk: dev_sk.public().raw(),
        issuer_sk: &ca_sk,
        is_ca: false,
        leaf_path_len: None,
        not_before: "260701000000Z",
        not_after: "260702000000Z",
        extra_exts: vec![
            der_ext(&[1, 3, 6, 1, 3, 20261, 1], false, &mask),
            der_ext(&[1, 3, 6, 1, 3, 20261, 2], false, b"SN-001"),
            der_ext(&[1, 3, 6, 1, 3, 20261, 3], false, &[0x07]),
        ],
    });
    let rec_valid = make_asic_rec(&valid_leaf);
    let t_nb = parse_utc_timestamp("2026-07-01T00:00:00Z").unwrap();
    let t_na = parse_utc_timestamp("2026-07-02T00:00:00Z").unwrap();
    assert!(matches!(
        verify_single_attestation(&rec_valid, std::slice::from_ref(&ca_der), Some(&format!("asic:sha256:{}", hex_encode(&mask))), t_nb - 1),
        AttestationStatus::Invalid(_)
    ));
    assert!(matches!(
        verify_single_attestation(&rec_valid, std::slice::from_ref(&ca_der), Some(&format!("asic:sha256:{}", hex_encode(&mask))), t_nb),
        AttestationStatus::Verified { .. }
    ));
    assert!(matches!(
        verify_single_attestation(&rec_valid, std::slice::from_ref(&ca_der), Some(&format!("asic:sha256:{}", hex_encode(&mask))), t_na),
        AttestationStatus::Verified { .. }
    ));
    assert!(matches!(
        verify_single_attestation(&rec_valid, std::slice::from_ref(&ca_der), Some(&format!("asic:sha256:{}", hex_encode(&mask))), t_na + 1),
        AttestationStatus::Invalid(_)
    ));

    // Unblown fuse bits (0x00, 0x03, 0x05, 0x06) must all fail.
    for bad_fuse in [0x00u8, 0x03, 0x05, 0x06] {
        let bad_leaf = build_ed25519_cert_window(Ed25519CertSpec {
            serial: 3,
            issuer_cn: "Foundry CA",
            subject_cn: "Device Fuse",
            subject_pk: dev_sk.public().raw(),
            issuer_sk: &ca_sk,
            is_ca: false,
            leaf_path_len: None,
            not_before: "260701000000Z",
            not_after: "260702000000Z",
            extra_exts: vec![
                der_ext(&[1, 3, 6, 1, 3, 20261, 1], false, &mask),
                der_ext(&[1, 3, 6, 1, 3, 20261, 2], false, b"SN-FUSE"),
                der_ext(&[1, 3, 6, 1, 3, 20261, 3], false, &[bad_fuse]),
            ],
        });
        assert!(matches!(
            verify_single_attestation(&make_asic_rec(&bad_leaf), std::slice::from_ref(&ca_der), Some(&format!("asic:sha256:{}", hex_encode(&mask))), t_nb),
            AttestationStatus::Invalid(_)
        ));
    }

    // Duplicate photomask OID rejected fail-closed.
    let dup_oid_leaf = build_ed25519_cert_window(Ed25519CertSpec {
        serial: 4,
        issuer_cn: "Foundry CA",
        subject_cn: "Device Dup",
        subject_pk: dev_sk.public().raw(),
        issuer_sk: &ca_sk,
        is_ca: false,
        leaf_path_len: None,
        not_before: "260701000000Z",
        not_after: "260702000000Z",
        extra_exts: vec![
            der_ext(&[1, 3, 6, 1, 3, 20261, 1], false, &mask),
            der_ext(&[1, 3, 6, 1, 3, 20261, 1], false, &[0x99u8; 32]),
            der_ext(&[1, 3, 6, 1, 3, 20261, 2], false, b"SN-DUP"),
            der_ext(&[1, 3, 6, 1, 3, 20261, 3], false, &[0x07]),
        ],
    });
    assert!(matches!(
        verify_single_attestation(&make_asic_rec(&dup_oid_leaf), std::slice::from_ref(&ca_der), Some(&format!("asic:sha256:{}", hex_encode(&mask))), t_nb),
        AttestationStatus::Invalid(_)
    ));

    // Leaf carrying pathLenConstraint rejected fail-closed.
    let pl_leaf = build_ed25519_cert_window(Ed25519CertSpec {
        serial: 5,
        issuer_cn: "Foundry CA",
        subject_cn: "Device PathLen",
        subject_pk: dev_sk.public().raw(),
        issuer_sk: &ca_sk,
        is_ca: false,
        leaf_path_len: Some(0),
        not_before: "260701000000Z",
        not_after: "260702000000Z",
        extra_exts: vec![
            der_ext(&[1, 3, 6, 1, 3, 20261, 1], false, &mask),
            der_ext(&[1, 3, 6, 1, 3, 20261, 2], false, b"SN-PL"),
            der_ext(&[1, 3, 6, 1, 3, 20261, 3], false, &[0x07]),
        ],
    });
    assert!(matches!(
        verify_single_attestation(&make_asic_rec(&pl_leaf), std::slice::from_ref(&ca_der), Some(&format!("asic:sha256:{}", hex_encode(&mask))), t_nb),
        AttestationStatus::Invalid(_)
    ));
}

#[test]
fn torture_05_portal_permutation_invariance_and_isolation() {
    let pub_a = sk("torture/portal-a-pub");
    let pub_b = sk("torture/portal-b-pub");
    let log_sk = sk("torture/portal-log");
    let wit_sk = sk("torture/portal-wit");

    let policy = AssurancePolicy {
        schema: "osg.assurance-policy/1".into(),
        policy_id: "portal-pol-1".into(),
        min_level: Some(1),
        require: vec!["signed".into(), "anchored".into()],
        logs: vec![LogPolicy {
            log_type: "envelope-log".into(),
            id: "log.utopia.invalid".into(),
            log_key: VKey::new("log.utopia.invalid", ALG_ED25519, log_sk.public()).encode(),
            witnesses: vec![VKey::new("wit1.utopia.invalid", ALG_COSIGNATURE_V1, wit_sk.public()).encode()],
            witness_threshold: 1,
        }],
        log_threshold: 1,
        attestations: vec![],
        cosigners: CosignerPolicy {
            keys: vec![],
            threshold: 0,
        },
        allowed_engine_digests: vec![],
        allowed_bundle_digests: vec![],
        allowed_model_digests: vec![],
            accepted_chains: vec![],
            require_cem_hardware_attested: false,
    };
    let pol_digest = policy.digest().unwrap();

    let portal_a = Portal {
        schema: "osg.portal/1".into(),
        portal_id: "utopia.alpha".into(),
        jurisdiction_id: "utopia".into(),
        stream_kind: "registry".into(),
        publishers: vec![PublisherSpec {
            id: "PUB-A".into(),
            keys: vec![pubkey_hex(&pub_a.public())],
            threshold: 1,
        }],
        fact_keys: vec!["entity_class".into(), "risk_band".into()],
        max_staleness_seconds: 3600,
        policy_digest: pol_digest.clone(),
    };
    let portal_b = Portal {
        schema: "osg.portal/1".into(),
        portal_id: "utopia.beta".into(),
        jurisdiction_id: "utopia".into(),
        stream_kind: "registry".into(),
        publishers: vec![PublisherSpec {
            id: "PUB-B".into(),
            keys: vec![pubkey_hex(&pub_b.public())],
            threshold: 1,
        }],
        fact_keys: vec!["entity_class".into()],
        max_staleness_seconds: 3600,
        policy_digest: pol_digest.clone(),
    };

    let make_fact = |portal_id: &str,
                     publisher_id: &str,
                     signer: &SecretKey,
                     field: &str,
                     value: Value,
                     observed_at: &str,
                     valid_from: &str,
                     valid_until: Option<&str>,
                     supersedes: Option<String>| {
        let mut f = PortalFact {
            schema: "osg.fact/1".into(),
            fact_id: String::new(),
            portal_id: portal_id.into(),
            publisher_id: publisher_id.into(),
            subject_id: "ent:acme".into(),
            field: field.into(),
            value,
            observed_at: observed_at.into(),
            valid_from: valid_from.into(),
            valid_until: valid_until.map(str::to_string),
            supersedes,
            sig_set: vec![],
            notarization: Notarization {
                schema: "osg.notarization/1".into(),
                subject_id: String::new(),
                subject_kind: "fact".into(),
                notarized_at: observed_at.into(),
                signers: vec![],
                stack: None,
                anchors: vec![],
                attestations: vec![],
                cosignatures: vec![],
            chain_anchors: vec![],
            },
        };
        f.fact_id = f.compute_id().unwrap();
        f.sig_set = vec![SignatureObj::sign(signer, "osg", DOMAIN_SIG, &f.fact_id)];
        let leaves = vec![leaf_hash(f.fact_id.as_bytes())];
        let root = tree_hash(&leaves);
        let ts = parse_utc_timestamp(observed_at).unwrap() as u64;
        let cp = build_signed_checkpoint("log.utopia.invalid", 1, &root, &log_sk,
            &[("wit1.utopia.invalid", &wit_sk, ts)],
        );
        f.notarization = Notarization {
            schema: "osg.notarization/1".into(),
            subject_id: f.fact_id.clone(),
            subject_kind: "fact".into(),
            notarized_at: observed_at.into(),
            signers: vec![SignatureObj::sign(signer, "osg", DOMAIN_SIG, &f.fact_id)],
            stack: None,
            anchors: vec![AnchorEntry {
                log_type: "envelope-log".into(),
                log_id: "log.utopia.invalid".into(),
                checkpoint: cp,
                leaf_index: 0,
                tree_size: 1,
                inclusion_proof: vec![],
            }],
            attestations: vec![],
            cosignatures: vec![],
            chain_anchors: vec![],
        };
        f
    };

    let mut policies = BTreeMap::new();
    policies.insert(pol_digest, policy);
    let mut req_portals = BTreeMap::new();
    req_portals.insert("entity_class".into(), "utopia.alpha".into());
    req_portals.insert("risk_band".into(), "utopia.alpha".into());
    let at_ts = parse_utc_timestamp("2026-07-01T12:00:00Z").unwrap();

    // 1. Permutation invariance with identical-value confirmation facts & duplicates.
    let f_ent_1 = make_fact(
        "utopia.alpha",
        "PUB-A",
        &pub_a,
        "entity_class",
        json!("standard"),
        "2026-07-01T11:10:00Z",
        "2024-01-01",
        None,
        None,
    );
    let f_ent_2 = make_fact(
        "utopia.alpha",
        "PUB-A",
        &pub_a,
        "entity_class",
        json!("standard"),
        "2026-07-01T11:30:00Z",
        "2024-01-01",
        None,
        None,
    );
    let f_risk_old = make_fact(
        "utopia.alpha",
        "PUB-A",
        &pub_a,
        "risk_band",
        json!("normal"),
        "2026-07-01T11:00:00Z",
        "2024-01-01",
        None,
        None,
    );
    let f_risk_new = make_fact(
        "utopia.alpha",
        "PUB-A",
        &pub_a,
        "risk_band",
        json!("high"),
        "2026-07-01T11:45:00Z",
        "2024-01-01",
        None,
        Some(f_risk_old.fact_id.clone()),
    );
    let order1 = vec![
        f_ent_1.clone(),
        f_ent_2.clone(),
        f_ent_2.clone(),
        f_risk_old.clone(),
        f_risk_new.clone(),
    ];
    let order2 = vec![
        f_risk_new.clone(),
        f_ent_2.clone(),
        f_risk_old.clone(),
        f_ent_1.clone(),
    ];
    let order3 = vec![
        f_risk_old.clone(),
        f_ent_1.clone(),
        f_risk_new.clone(),
        f_ent_2.clone(),
    ];

    let s1 = verify_portal_facts(&PortalVerifyRequest {
        portals: &[portal_a.clone(), portal_b.clone()],
        policies_by_digest: &policies,
        required_portals: &req_portals,
        facts: &order1,
        revocations: &[],
        extra_keys: &KeyResolver::default(),
        subject_id: "ent:acme",
        as_of_date: "2026-07-01",
        at_ts,
    })
    .unwrap();
    for perm in [order2, order3] {
        let sp = verify_portal_facts(&PortalVerifyRequest {
            portals: &[portal_a.clone(), portal_b.clone()],
            policies_by_digest: &policies,
            required_portals: &req_portals,
            facts: &perm,
            revocations: &[],
            extra_keys: &KeyResolver::default(),
            subject_id: "ent:acme",
            as_of_date: "2026-07-01",
            at_ts,
        })
        .unwrap();
        assert_eq!(s1, sp, "portal snapshot must be permutation-invariant");
    }
    assert_eq!(s1.provenance[0].fact_id, f_ent_2.fact_id);

    // 2. Cross-portal revocation isolation: Portal B cannot revoke Portal A's fact.
    let mut rogue_rev = FactRevocation {
        schema: "osg.fact-revocation/1".into(),
        portal_id: "utopia.beta".into(),
        publisher_id: "PUB-B".into(),
        fact_id: f_ent_2.fact_id.clone(),
        revoked_at: "2026-07-01T11:50:00Z".into(),
        reason: "cross-portal spoof".into(),
        sig_set: vec![],
    };
    let r_id = rogue_rev.compute_id().unwrap();
    rogue_rev.sig_set = vec![SignatureObj::sign(&pub_b, "osg", DOMAIN_SIG, &r_id)];
    let still_ok = verify_portal_facts(&PortalVerifyRequest {
        portals: &[portal_a.clone(), portal_b.clone()],
        policies_by_digest: &policies,
        required_portals: &req_portals,
        facts: &[f_ent_2.clone(), f_risk_new.clone()],
        revocations: &[rogue_rev],
        extra_keys: &KeyResolver::default(),
        subject_id: "ent:acme",
        as_of_date: "2026-07-01",
        at_ts,
    });
    assert!(still_ok.is_ok(), "portal B revocation must not revoke portal A fact");

    // 3. Cross-field supersession attack rejected fail-closed.
    let cross_sup = make_fact(
        "utopia.alpha",
        "PUB-A",
        &pub_a,
        "risk_band",
        json!("high"),
        "2026-07-01T11:50:00Z",
        "2024-01-01",
        None,
        Some(f_ent_2.fact_id.clone()),
    );
    let err_cross = verify_portal_facts(&PortalVerifyRequest {
        portals: std::slice::from_ref(&portal_a),
        policies_by_digest: &policies,
        required_portals: &req_portals,
        facts: &[f_ent_2.clone(), cross_sup],
        revocations: &[],
        extra_keys: &KeyResolver::default(),
        subject_id: "ent:acme",
        as_of_date: "2026-07-01",
        at_ts,
    })
    .unwrap_err();
    assert!(matches!(err_cross, PortalError::InvalidFact { .. }));

    // 4. Backward-time supersession rejected fail-closed.
    let backward_sup = make_fact(
        "utopia.alpha",
        "PUB-A",
        &pub_a,
        "risk_band",
        json!("normal"),
        "2026-07-01T11:10:00Z",
        "2024-01-01",
        None,
        Some(f_risk_new.fact_id.clone()),
    );
    assert!(matches!(
        verify_portal_facts(&PortalVerifyRequest {
            portals: std::slice::from_ref(&portal_a),
            policies_by_digest: &policies,
            required_portals: &req_portals,
            facts: &[f_ent_2.clone(), f_risk_new.clone(), backward_sup],
            revocations: &[],
            extra_keys: &KeyResolver::default(),
            subject_id: "ent:acme",
            as_of_date: "2026-07-01",
            at_ts,
        }),
        Err(PortalError::InvalidFact { .. })
    ));

    // 5. Inverted validity window (valid_until < valid_from) rejected.
    let inv_win = make_fact(
        "utopia.alpha",
        "PUB-A",
        &pub_a,
        "risk_band",
        json!("normal"),
        "2026-07-01T11:50:00Z",
        "2026-08-01",
        Some("2026-06-01"),
        None,
    );
    assert!(matches!(
        verify_portal_facts(&PortalVerifyRequest {
            portals: std::slice::from_ref(&portal_a),
            policies_by_digest: &policies,
            required_portals: &req_portals,
            facts: &[f_ent_2.clone(), inv_win],
            revocations: &[],
            extra_keys: &KeyResolver::default(),
            subject_id: "ent:acme",
            as_of_date: "2026-07-01",
            at_ts,
        }),
        Err(PortalError::InvalidFact { .. })
    ));

    // 6. Exact staleness & future observation boundaries.
    let at_exact_max = make_fact(
        "utopia.alpha",
        "PUB-A",
        &pub_a,
        "risk_band",
        json!("normal"),
        "2026-07-01T11:00:00Z",
        "2024-01-01",
        None,
        None,
    );
    assert!(verify_portal_facts(&PortalVerifyRequest {
        portals: std::slice::from_ref(&portal_a),
        policies_by_digest: &policies,
        required_portals: &req_portals,
        facts: &[f_ent_2.clone(), at_exact_max],
        revocations: &[],
        extra_keys: &KeyResolver::default(),
        subject_id: "ent:acme",
        as_of_date: "2026-07-01",
        at_ts,
    })
    .is_ok());

    let one_sec_stale = make_fact(
        "utopia.alpha",
        "PUB-A",
        &pub_a,
        "risk_band",
        json!("normal"),
        "2026-07-01T10:59:59Z",
        "2024-01-01",
        None,
        None,
    );
    assert!(matches!(
        verify_portal_facts(&PortalVerifyRequest {
            portals: std::slice::from_ref(&portal_a),
            policies_by_digest: &policies,
            required_portals: &req_portals,
            facts: &[f_ent_2.clone(), one_sec_stale],
            revocations: &[],
            extra_keys: &KeyResolver::default(),
            subject_id: "ent:acme",
            as_of_date: "2026-07-01",
            at_ts,
        }),
        Err(PortalError::StaleFact { age_seconds: 3601, .. })
    ));

    let future_obs = make_fact(
        "utopia.alpha",
        "PUB-A",
        &pub_a,
        "risk_band",
        json!("normal"),
        "2026-07-01T12:00:01Z",
        "2024-01-01",
        None,
        None,
    );
    assert!(matches!(
        verify_portal_facts(&PortalVerifyRequest {
            portals: std::slice::from_ref(&portal_a),
            policies_by_digest: &policies,
            required_portals: &req_portals,
            facts: &[f_ent_2, future_obs],
            revocations: &[],
            extra_keys: &KeyResolver::default(),
            subject_id: "ent:acme",
            as_of_date: "2026-07-01",
            at_ts,
        }),
        Err(PortalError::MissingFact { .. })
    ));
}

#[test]
fn torture_06_closed_loop_court_order_to_module_01_feedback() {
    let pub_sk = sk("loop/portal-pub");
    let court_sk = sk("loop/supreme-court");
    let reg_sk = sk("loop/registrar");
    let party_sk = sk("loop/party");
    let beacon_sk = sk("loop/beacon");
    let log_sk = sk("loop/log");
    let wit_sk = sk("loop/wit");

    let policy = AssurancePolicy {
        schema: "osg.assurance-policy/1".into(),
        policy_id: "loop-pol".into(),
        min_level: Some(1),
        require: vec!["signed".into(), "anchored".into()],
        logs: vec![LogPolicy {
            log_type: "envelope-log".into(),
            id: "log.utopia.invalid".into(),
            log_key: VKey::new("log.utopia.invalid", ALG_ED25519, log_sk.public()).encode(),
            witnesses: vec![VKey::new("wit1.utopia.invalid", ALG_COSIGNATURE_V1, wit_sk.public()).encode()],
            witness_threshold: 1,
        }],
        log_threshold: 1,
        attestations: vec![],
        cosigners: CosignerPolicy {
            keys: vec![],
            threshold: 0,
        },
        allowed_engine_digests: vec![],
        allowed_bundle_digests: vec![],
        allowed_model_digests: vec![],
            accepted_chains: vec![],
            require_cem_hardware_attested: false,
    };
    let pol_digest = policy.digest().unwrap();
    let mut policies = BTreeMap::new();
    policies.insert(pol_digest.clone(), policy.clone());

    let portal = Portal {
        schema: "osg.portal/1".into(),
        portal_id: "utopia.registry".into(),
        jurisdiction_id: "utopia".into(),
        stream_kind: "registry".into(),
        publishers: vec![PublisherSpec {
            id: "UTOPIA-REG".into(),
            keys: vec![pubkey_hex(&pub_sk.public())],
            threshold: 1,
        }],
        fact_keys: vec!["entity_class".into(), "license_tags".into(), "risk_band".into()],
        max_staleness_seconds: 86_400,
        policy_digest: pol_digest.clone(),
    };

    let notarize_id = |signer: &SecretKey, sub: &str, kind: &str, at: &str| {
        let ts = parse_utc_timestamp(at).unwrap() as u64;
        let leaves = vec![leaf_hash(sub.as_bytes())];
        let root = tree_hash(&leaves);
        let cp = build_signed_checkpoint("log.utopia.invalid", 1, &root, &log_sk,
            &[("wit1.utopia.invalid", &wit_sk, ts)],
        );
        Notarization {
            schema: "osg.notarization/1".into(),
            subject_id: sub.into(),
            subject_kind: kind.into(),
            notarized_at: at.into(),
            signers: vec![SignatureObj::sign(signer, "osg", DOMAIN_SIG, sub)],
            stack: None,
            anchors: vec![AnchorEntry {
                log_type: "envelope-log".into(),
                log_id: "log.utopia.invalid".into(),
                checkpoint: cp,
                leaf_index: 0,
                tree_size: 1,
                inclusion_proof: vec![],
            }],
            attestations: vec![],
            cosignatures: vec![],
            chain_anchors: vec![],
        }
    };

    let make_facts = |obs: &str| {
        let pairs = [
            ("entity_class", json!("standard")),
            ("license_tags", json!(["custody"])),
            ("risk_band", json!("normal")),
        ];
        pairs
            .into_iter()
            .map(|(k, v)| {
                let mut f = PortalFact {
                    schema: "osg.fact/1".into(),
                    fact_id: String::new(),
                    portal_id: "utopia.registry".into(),
                    publisher_id: "UTOPIA-REG".into(),
                    subject_id: "ent:acme".into(),
                    field: k.into(),
                    value: v,
                    observed_at: obs.into(),
                    valid_from: "2024-01-01".into(),
                    valid_until: None,
                    supersedes: None,
                    sig_set: vec![],
                    notarization: notarize_id(&pub_sk, "sha256:0000000000000000000000000000000000000000000000000000000000000000", "fact", obs),
                };
                f.fact_id = f.compute_id().unwrap();
                f.sig_set = vec![SignatureObj::sign(&pub_sk, "osg", DOMAIN_SIG, &f.fact_id)];
                f.notarization = notarize_id(&pub_sk, &f.fact_id, "fact", obs);
                f
            })
            .collect::<Vec<_>>()
    };

    let bundle_orig = load_utopia_bundle();
    let engine_sha = "5eccc412863eb6c5875e96212e953d7ec19915a0afc7d63cb465b4739cd7d20a".to_string();
    let mut req_portals = BTreeMap::new();
    for f in ["entity_class", "license_tags", "risk_band"] {
        req_portals.insert(f.into(), "utopia.registry".into());
    }
    let charter = Charter {
        schema: "osg.charter/1".into(),
        charter_id: "LOOP-V1".into(),
        jurisdiction_id: "utopia".into(),
        rule_id: "utopia_licensing_bond".into(),
        bundle_sha256: bundle_orig.sha256.clone(),
        engine_wasm_sha256: engine_sha.clone(),
        required_portals: req_portals,
        assurance_policy_digest: pol_digest,
        outcomes: OutcomeSpace::Numeric {
            numeric_unit: "CRD".into(),
        },
        auto_judgment: AutoJudgmentConfig {
            enabled: true,
            execution_class: "E3".into(),
            min_support_level: 5,
            block_on_contested: true,
            block_on_court_flag: vec!["suspension".into(), "struck_down".into()],
            dispute_window_seconds: 86_400,
            escalation_level: 1,
        },
        levels: vec![CharterLevel {
            level: 1,
            authority_id: "SUPREME-COURT".into(),
            role: "supreme_court".into(),
            decide_within_seconds: 864_000,
            on_silence: SilenceRule::Outcome {
                outcome: "125000.00".into(),
            },
            appeal_within_seconds: None,
            can_emit_court_flag: true,
            can_close_fork: true,
            judgment_panel: None,
        }],
        separation_policy: None,
    };

    // Step 1: On 2026-03-15 (U01 is L2 open), automatic judgment refuses and escalates.
    let facts_mar = make_facts("2026-03-15T11:30:00Z");
    let esc = evaluate_auto_judgment(&AutoJudgmentRequest {
        charter: &charter,
        bundle: &bundle_orig,
        engine_wasm_sha256: &engine_sha,
        portals: std::slice::from_ref(&portal),
        policies_by_digest: &policies,
        facts: &facts_mar,
        revocations: &[],
        extra_keys: &KeyResolver::default(),
        subject_id: "ent:acme",
        as_of_date: "2026-03-15",
        evaluated_at: "2026-03-15T12:00:00Z",
        outcome_field: "required_bond_crd",
    })
    .unwrap();
    assert_eq!(esc.mode, "escalated");
    assert_eq!(esc.escalation_reasons, vec!["insufficient_support_level"]);

    // Step 2: Run Module 02 court ledger and emit a real Module 01 closure (full_rate, scope=everyone)
    // plus a Module 01 court_flag (suspension) on a second case.
    let mut ledger = DecisionLedger::new();
    let genesis = GenesisRecord {
        schema: "osg.genesis/1".into(),
        network: "utopia-loop".into(),
        created_at: "2026-01-01T00:00:00Z".into(),
        authorities: vec![AuthoritySpec {
            id: "SUPREME-COURT".into(),
            keys: vec![pubkey_hex(&court_sk.public())],
            threshold: 1,
        }],
        registrars: vec![AuthoritySpec {
            id: "REG-1".into(),
            keys: vec![pubkey_hex(&reg_sk.public())],
            threshold: 1,
        }],
        operators: vec![],
        beacon: BeaconSpec {
            scheme: "ed25519-chain".into(),
            public_key: pubkey_hex(&beacon_sk.public()),
        },
        portals: vec![portal.clone()],
        assurance_policies: vec![policy],
        charters: vec![charter.clone()],
        rekey_delay_seconds: 3600,
        sig_set: vec![],
    };
    ledger
        .apply_entry(
            &LedgerEntry {
                time: "2026-01-01T00:00:00Z".into(),
                record: sign_obj_without(
                    serde_json::to_value(&genesis).unwrap(),
                    "genesis",
                    &["sig_set"],
                    &[&court_sk, &reg_sk],
                ),
            },
            &KeyResolver::default(),
        )
        .unwrap();
    let party = PartyRecord {
        schema: "osg.party/1".into(),
        network: "utopia-loop".into(),
        party_id: "acme".into(),
        key: pubkey_hex(&party_sk.public()),
        registrar: "REG-1".into(),
        sig_set: vec![],
    };
    ledger
        .apply_entry(
            &LedgerEntry {
                time: "2026-01-02T00:00:00Z".into(),
                record: sign_obj_without(
                    serde_json::to_value(&party).unwrap(),
                    "party",
                    &["sig_set"],
                    &[&reg_sk, &party_sk],
                ),
            },
            &KeyResolver::default(),
        )
        .unwrap();
    let case_rec = CaseRecord {
        schema: "osg.case/1".into(),
        case_id: "LOOP-CASE-1".into(),
        charter_id: "LOOP-V1".into(),
        opened_by: "party".into(),
        party: "REG-1/acme".into(),
        as_of_date: "2026-03-15".into(),
        facts_digest: esc.facts_digest.clone(),
        fact_ids: esc.fact_ids.clone(),
        auto_judgment: Some(AutoJudgmentAttachment {
            mode: "escalated".into(),
            execution_class: "E3".into(),
            outcome: None,
            trace_digest: esc.trace_digest.clone(),
            escalation_reasons: esc.escalation_reasons.clone(),
            notarization: None,
        }),
        sig_set: vec![],
    };
    ledger
        .apply_entry(
            &LedgerEntry {
                time: "2026-03-15T12:00:00Z".into(),
                record: sign_obj_without(
                    serde_json::to_value(&case_rec).unwrap(),
                    "case",
                    &["sig_set"],
                    &[&party_sk],
                ),
            },
            &KeyResolver::default(),
        )
        .unwrap();
    let dec = DecisionRecord {
        schema: "osg.decision/1".into(),
        case_id: "LOOP-CASE-1".into(),
        level: 1,
        outcome: "125000.00".into(),
        reasons: "Supreme Court closes U01 on full_rate erga omnes.".into(),
        cited_provisions: vec!["act_alpha_2025:art.1".into()],
        deviation: None,
        sig_set: vec![],
        notarization: None,
    };
    ledger
        .apply_entry(
            &LedgerEntry {
                time: "2026-03-16T10:00:00Z".into(),
                record: sign_obj_without(
                    serde_json::to_value(&dec).unwrap(),
                    "decision",
                    &["sig_set", "notarization"],
                    &[&court_sk],
                ),
            },
            &KeyResolver::default(),
        )
        .unwrap();

    // Emit closure order (resolving U01 -> full_rate globally from 2026-03-01).
    let mut closure_ord = CourtOrderRecord {
        schema: "osg.court-order/1".into(),
        order_id: "SC-CLOSE-2026".into(),
        case_id: "LOOP-CASE-1".into(),
        level: 1,
        authority_id: "SUPREME-COURT".into(),
        order_kind: "closure".into(),
        fork_id: Some("U01_bond_multiplier".into()),
        court_flag: None,
        closure: Some(json!({
            "operation": "resolve",
            "act": "SC-CLOSE-2026",
            "author": "council_utopia",
            "scope": "everyone",
            "valid_from": "2026-03-01",
            "effect_start": "2026-03-01",
            "source": "https://example.invalid/sc-close-2026",
            "target_branch": "full_rate"
        })),
        sig_set: vec![],
        notarization: notarize_id(&court_sk, "sha256:0000000000000000000000000000000000000000000000000000000000000000", "court_order", "2026-03-16T10:05:00Z"),
    };
    let mut ov = serde_json::to_value(&closure_ord).unwrap();
    ov.as_object_mut().unwrap().remove("sig_set");
    ov.as_object_mut().unwrap().remove("notarization");
    let oid = domain_digest("osg", "court-order", &ov).unwrap();
    closure_ord.sig_set = vec![SignatureObj::sign(&court_sk, "osg", DOMAIN_SIG, &oid)];
    closure_ord.notarization = notarize_id(&court_sk, &oid, "court_order", "2026-03-16T10:05:00Z");
    ledger
        .apply_entry(
            &LedgerEntry {
                time: "2026-03-16T10:05:00Z".into(),
                record: serde_json::to_value(&closure_ord).unwrap(),
            },
            &KeyResolver::default(),
        )
        .unwrap();

    // Also emit a suspension court_flag order.
    let mut flag_ord = CourtOrderRecord {
        schema: "osg.court-order/1".into(),
        order_id: "SC-SUSP-2026".into(),
        case_id: "LOOP-CASE-1".into(),
        level: 1,
        authority_id: "SUPREME-COURT".into(),
        order_kind: "court_flag".into(),
        fork_id: Some("U01_bond_multiplier".into()),
        court_flag: Some(json!({
            "object": "U01_bond_multiplier",
            "effect": "suspension",
            "scope": "everyone",
            "interval": {"start": "2026-06-01", "end": "2026-12-31"},
            "case": "LOOP-CASE-1",
            "source": "https://example.invalid/sc-susp-2026",
            "fork_id": "U01_bond_multiplier"
        })),
        closure: None,
        sig_set: vec![],
        notarization: notarize_id(&court_sk, "sha256:0000000000000000000000000000000000000000000000000000000000000000", "court_order", "2026-03-16T10:10:00Z"),
    };
    let mut fv = serde_json::to_value(&flag_ord).unwrap();
    fv.as_object_mut().unwrap().remove("sig_set");
    fv.as_object_mut().unwrap().remove("notarization");
    let fid = domain_digest("osg", "court-order", &fv).unwrap();
    flag_ord.sig_set = vec![SignatureObj::sign(&court_sk, "osg", DOMAIN_SIG, &fid)];
    flag_ord.notarization = notarize_id(&court_sk, &fid, "court_order", "2026-03-16T10:10:00Z");
    ledger
        .apply_entry(
            &LedgerEntry {
                time: "2026-03-16T10:10:00Z".into(),
                record: serde_json::to_value(&flag_ord).unwrap(),
            },
            &KeyResolver::default(),
        )
        .unwrap();

    let st = ledger
        .status("LOOP-CASE-1", parse_utc_timestamp("2026-03-16T12:00:00Z").unwrap())
        .unwrap();
    assert_eq!(st.court_orders.len(), 2);
    assert!(st.court_orders[0].closes_globally);
    assert!(!st.court_orders[1].closes_globally);

    // Step 3a: An unauthorized closure author (not in jurisdiction.json) MUST NOT close the fork in Module 01.
    let mut unauth_closure = st.court_orders[0].closure.clone().unwrap();
    unauth_closure["author"] = json!("UNLISTED-AUTHORITY");
    let mut bundle_unauth = bundle_orig.clone();
    let unauth_forks: Vec<String> = bundle_orig
        .files
        .forks_jsonl
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|line| {
            let mut v: Value = serde_json::from_str(line).unwrap();
            if v.get("id").and_then(Value::as_str) == Some("U01_bond_multiplier") {
                v["closure"] = unauth_closure.clone();
            }
            serde_json::to_string(&v).unwrap()
        })
        .collect();
    bundle_unauth.files.forks_jsonl = format!("{}\n", unauth_forks.join("\n"));
    bundle_unauth.sha256 = bundle_unauth.compute_sha256();
    let mut charter_unauth = charter.clone();
    charter_unauth.bundle_sha256 = bundle_unauth.sha256.clone();
    let still_esc = evaluate_auto_judgment(&AutoJudgmentRequest {
        charter: &charter_unauth,
        bundle: &bundle_unauth,
        engine_wasm_sha256: &engine_sha,
        portals: std::slice::from_ref(&portal),
        policies_by_digest: &policies,
        facts: &facts_mar,
        revocations: &[],
        extra_keys: &KeyResolver::default(),
        subject_id: "ent:acme",
        as_of_date: "2026-03-15",
        evaluated_at: "2026-03-15T12:00:00Z",
        outcome_field: "required_bond_crd",
    })
    .unwrap();
    assert_eq!(still_esc.mode, "escalated");

    // Step 3b: Authorized emitted Module 01 closure (author = council_utopia) closes U01 to L5!
    let emitted_closure = st.court_orders[0].closure.clone().unwrap();
    let mut bundle_closed = bundle_orig.clone();
    let new_forks: Vec<String> = bundle_orig
        .files
        .forks_jsonl
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|line| {
            let mut v: Value = serde_json::from_str(line).unwrap();
            if v.get("id").and_then(Value::as_str) == Some("U01_bond_multiplier") {
                v["closure"] = emitted_closure.clone();
            }
            serde_json::to_string(&v).unwrap()
        })
        .collect();
    bundle_closed.files.forks_jsonl = format!("{}\n", new_forks.join("\n"));
    bundle_closed.sha256 = bundle_closed.compute_sha256();
    let mut charter_closed = charter.clone();
    charter_closed.bundle_sha256 = bundle_closed.sha256.clone();

    let auto_after_closure = evaluate_auto_judgment(&AutoJudgmentRequest {
        charter: &charter_closed,
        bundle: &bundle_closed,
        engine_wasm_sha256: &engine_sha,
        portals: std::slice::from_ref(&portal),
        policies_by_digest: &policies,
        facts: &facts_mar,
        revocations: &[],
        extra_keys: &KeyResolver::default(),
        subject_id: "ent:acme",
        as_of_date: "2026-03-15",
        evaluated_at: "2026-03-15T12:00:00Z",
        outcome_field: "required_bond_crd",
    })
    .unwrap();
    assert_eq!(auto_after_closure.mode, "automatic");
    assert_eq!(auto_after_closure.outcome.as_deref(), Some("125000.00"));

    // Step 4: Inject emitted Module 01 suspension court_flag into L5 2026-07-01 bundle -> MUST block!
    let emitted_flag = st.court_orders[1].court_flag.clone().unwrap();
    let mut bundle_flagged = bundle_orig;
    let flagged_forks: Vec<String> = bundle_flagged
        .files
        .forks_jsonl
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|line| {
            let mut v: Value = serde_json::from_str(line).unwrap();
            if v.get("id").and_then(Value::as_str) == Some("U01_bond_multiplier") {
                v["court"] = emitted_flag.clone();
            }
            serde_json::to_string(&v).unwrap()
        })
        .collect();
    bundle_flagged.files.forks_jsonl = format!("{}\n", flagged_forks.join("\n"));
    bundle_flagged.sha256 = bundle_flagged.compute_sha256();
    let mut charter_flagged = charter;
    charter_flagged.bundle_sha256 = bundle_flagged.sha256.clone();

    let facts_jul = make_facts("2026-07-01T11:30:00Z");
    let blocked = evaluate_auto_judgment(&AutoJudgmentRequest {
        charter: &charter_flagged,
        bundle: &bundle_flagged,
        engine_wasm_sha256: &engine_sha,
        portals: std::slice::from_ref(&portal),
        policies_by_digest: &policies,
        facts: &facts_jul,
        revocations: &[],
        extra_keys: &KeyResolver::default(),
        subject_id: "ent:acme",
        as_of_date: "2026-07-01",
        evaluated_at: "2026-07-01T12:00:00Z",
        outcome_field: "required_bond_crd",
    })
    .unwrap();
    assert_eq!(blocked.mode, "escalated");
    assert!(blocked.escalation_reasons.contains(&"blocking_court_flag".to_string()));
}

#[test]
fn torture_07_ledger_rekey_thresholds_numeric_tolerance_and_boundaries() {
    let auth1_k1 = sk("sm/auth1-k1");
    let auth1_k2 = sk("sm/auth1-k2");
    let court_sk = sk("sm/court");
    let reg_sk = sk("sm/reg");
    let party_k1 = sk("sm/party-k1");
    let party_k2 = sk("sm/party-k2");
    let party_k3 = sk("sm/party-k3");
    let op1 = sk("sm/op1");
    let op2 = sk("sm/op2");
    let op3 = sk("sm/op3");
    let op4 = sk("sm/op4");
    let beacon_sk = sk("sm/beacon");
    let log_sk = sk("sm/log");
    let wit_sk = sk("sm/wit");

    let policy = AssurancePolicy {
        schema: "osg.assurance-policy/1".into(),
        policy_id: "sm-pol".into(),
        min_level: Some(1),
        require: vec!["signed".into(), "anchored".into()],
        logs: vec![LogPolicy {
            log_type: "envelope-log".into(),
            id: "log.utopia.invalid".into(),
            log_key: VKey::new("log.utopia.invalid", ALG_ED25519, log_sk.public()).encode(),
            witnesses: vec![VKey::new("wit1.utopia.invalid", ALG_COSIGNATURE_V1, wit_sk.public()).encode()],
            witness_threshold: 1,
        }],
        log_threshold: 1,
        attestations: vec![],
        cosigners: CosignerPolicy {
            keys: vec![],
            threshold: 0,
        },
        allowed_engine_digests: vec![],
        allowed_bundle_digests: vec![],
        allowed_model_digests: vec![],
            accepted_chains: vec![],
            require_cem_hardware_attested: false,
    };
    let pol_digest = policy.digest().unwrap();
    let model_digest = format!("sha256:{}", sha256_hex(b"sm-model"));
    let mut req_p = BTreeMap::new();
    req_p.insert("entity_class".into(), "utopia.registry".into());

    // Charter 1: E0 with 0 dispute window (immediate automatic finality), 2-of-2 Level 1 authority,
    // 4-operator numeric panel with tolerance_bp = 500 (5%).
    let charter_num = Charter {
        schema: "osg.charter/1".into(),
        charter_id: "SM-NUM".into(),
        jurisdiction_id: "utopia".into(),
        rule_id: "utopia_licensing_bond".into(),
        bundle_sha256: "3db7891ff72af7797b38ddf5dad719de9f6aeb99d6d3ecf7b2618e437d195687".into(),
        engine_wasm_sha256: "5eccc412863eb6c5875e96212e953d7ec19915a0afc7d63cb465b4739cd7d20a".into(),
        required_portals: req_p.clone(),
        assurance_policy_digest: pol_digest.clone(),
        outcomes: OutcomeSpace::Numeric {
            numeric_unit: "CRD".into(),
        },
        auto_judgment: AutoJudgmentConfig {
            enabled: true,
            execution_class: "E0".into(),
            min_support_level: 5,
            block_on_contested: true,
            block_on_court_flag: vec!["suspension".into()],
            dispute_window_seconds: 0,
            escalation_level: 1,
        },
        levels: vec![
            CharterLevel {
                level: 1,
                authority_id: "AGENCY-2OF2".into(),
                role: "agency".into(),
                decide_within_seconds: 10_000,
                on_silence: SilenceRule::Keyword("escalate".into()),
                appeal_within_seconds: Some(3_600),
                can_emit_court_flag: false,
                can_close_fork: false,
                judgment_panel: Some(JudgmentPanelConfig {
                    models: vec![PinnedModel { id: "m1".into(), digest: model_digest.clone(), model_family: None }],
                    panel_size: 4,
                    quorum: 3,
                    commit_reveal_required: false,
                        commit_within_seconds: None,
                        max_share_per_model_family_bp: None,
                        min_model_families: None,
                        run_within_seconds: 1_000,
                    aggregation: "median".into(),
                    tolerance_bp: Some(500),
                    require_run_attestation: false,
                }),
            },
            CharterLevel {
                level: 2,
                authority_id: "COURT-1".into(),
                role: "supreme_court".into(),
                decide_within_seconds: 10_000,
                on_silence: SilenceRule::Keyword("upheld".into()),
                appeal_within_seconds: None,
                can_emit_court_flag: true,
                can_close_fork: true,
                judgment_panel: None,
            },
        ],
        separation_policy: None,
    };

    // Charter 2: E3 with 3600s dispute window, categorical majority panel (size 2 -> tie yields "split").
    let charter_cat = Charter {
        schema: "osg.charter/1".into(),
        charter_id: "SM-CAT".into(),
        jurisdiction_id: "utopia".into(),
        rule_id: "utopia_licensing_bond".into(),
        bundle_sha256: "3db7891ff72af7797b38ddf5dad719de9f6aeb99d6d3ecf7b2618e437d195687".into(),
        engine_wasm_sha256: "5eccc412863eb6c5875e96212e953d7ec19915a0afc7d63cb465b4739cd7d20a".into(),
        required_portals: req_p,
        assurance_policy_digest: pol_digest.clone(),
        outcomes: OutcomeSpace::Categorical {
            categorical: vec!["grant".into(), "deny".into()],
        },
        auto_judgment: AutoJudgmentConfig {
            enabled: true,
            execution_class: "E3".into(),
            min_support_level: 5,
            block_on_contested: true,
            block_on_court_flag: vec!["suspension".into()],
            dispute_window_seconds: 3_600,
            escalation_level: 1,
        },
        levels: vec![CharterLevel {
            level: 1,
            authority_id: "COURT-1".into(),
            role: "supreme_court".into(),
            decide_within_seconds: 10_000,
            on_silence: SilenceRule::Outcome {
                outcome: "deny".into(),
            },
            appeal_within_seconds: None,
            can_emit_court_flag: true,
            can_close_fork: true,
            judgment_panel: Some(JudgmentPanelConfig {
                models: vec![PinnedModel { id: "m1".into(), digest: model_digest.clone(), model_family: None }],
                panel_size: 2,
                quorum: 2,
                commit_reveal_required: false,
                        commit_within_seconds: None,
                        max_share_per_model_family_bp: None,
                        min_model_families: None,
                        run_within_seconds: 1_000,
                aggregation: "majority".into(),
                tolerance_bp: None,
                require_run_attestation: false,
            }),
        }],
        separation_policy: None,
    };

    // Validate Charter::validate rejects E3 with dispute_window=0 and Level 1 on_silence=upheld.
    let mut bad_e3 = charter_cat.clone();
    bad_e3.auto_judgment.dispute_window_seconds = 0;
    assert!(bad_e3.validate(4).is_err());
    let mut bad_upheld = charter_cat.clone();
    bad_upheld.levels[0].on_silence = SilenceRule::Keyword("upheld".into());
    assert!(bad_upheld.validate(4).is_err());

    let portal = Portal {
        schema: "osg.portal/1".into(),
        portal_id: "utopia.registry".into(),
        jurisdiction_id: "utopia".into(),
        stream_kind: "registry".into(),
        publishers: vec![PublisherSpec {
            id: "PUB-1".into(),
            keys: vec![pubkey_hex(&sk("sm/pub").public())],
            threshold: 1,
        }],
        fact_keys: vec!["entity_class".into()],
        max_staleness_seconds: 3600,
        policy_digest: pol_digest,
    };

    let notarize = |signer: &SecretKey, sub: &str, kind: &str, at: &str| {
        let ts = parse_utc_timestamp(at).unwrap() as u64;
        let root = tree_hash(&[leaf_hash(sub.as_bytes())]);
        let cp = build_signed_checkpoint("log.utopia.invalid", 1, &root, &log_sk,
            &[("wit1.utopia.invalid", &wit_sk, ts)],
        );
        Notarization {
            schema: "osg.notarization/1".into(),
            subject_id: sub.into(),
            subject_kind: kind.into(),
            notarized_at: at.into(),
            signers: vec![SignatureObj::sign(signer, "osg", DOMAIN_SIG, sub)],
            stack: None,
            anchors: vec![AnchorEntry {
                log_type: "envelope-log".into(),
                log_id: "log.utopia.invalid".into(),
                checkpoint: cp,
                leaf_index: 0,
                tree_size: 1,
                inclusion_proof: vec![],
            }],
            attestations: vec![],
            cosignatures: vec![],
            chain_anchors: vec![],
        }
    };

    let mut ledger = DecisionLedger::new();
    let genesis = GenesisRecord {
        schema: "osg.genesis/1".into(),
        network: "utopia-sm".into(),
        created_at: "2026-01-01T00:00:00Z".into(),
        authorities: vec![
            AuthoritySpec {
                id: "AGENCY-2OF2".into(),
                keys: vec![pubkey_hex(&auth1_k1.public()), pubkey_hex(&auth1_k2.public())],
                threshold: 2,
            },
            AuthoritySpec {
                id: "COURT-1".into(),
                keys: vec![pubkey_hex(&court_sk.public())],
                threshold: 1,
            },
        ],
        registrars: vec![AuthoritySpec {
            id: "REG-1".into(),
            keys: vec![pubkey_hex(&reg_sk.public())],
            threshold: 1,
        }],
        operators: vec![
            OperatorSpec { id: "OP-1".into(), keys: vec![pubkey_hex(&op1.public())] , group: None, vendor: None, site: None },
            OperatorSpec { id: "OP-2".into(), keys: vec![pubkey_hex(&op2.public())] , group: None, vendor: None, site: None },
            OperatorSpec { id: "OP-3".into(), keys: vec![pubkey_hex(&op3.public())] , group: None, vendor: None, site: None },
            OperatorSpec { id: "OP-4".into(), keys: vec![pubkey_hex(&op4.public())] , group: None, vendor: None, site: None },
        ],
        beacon: BeaconSpec {
            scheme: "ed25519-chain".into(),
            public_key: pubkey_hex(&beacon_sk.public()),
        },
        portals: vec![portal],
        assurance_policies: vec![policy],
        charters: vec![charter_num, charter_cat],
        rekey_delay_seconds: 3600,
        sig_set: vec![],
    };
    ledger
        .apply_entry(
            &LedgerEntry {
                time: "2026-01-01T00:00:00Z".into(),
                record: sign_obj_without(
                    serde_json::to_value(&genesis).unwrap(),
                    "genesis",
                    &["sig_set"],
                    &[&auth1_k1, &auth1_k2, &court_sk, &reg_sk, &op1, &op2, &op3, &op4],
                ),
            },
            &KeyResolver::default(),
        )
        .unwrap();

    // 1. Two-stage party rekey regression test: second unconfirmed rekey must NEVER revert to pk1!
    let reg_p1 = PartyRecord {
        schema: "osg.party/1".into(),
        network: "utopia-sm".into(),
        party_id: "acme".into(),
        key: pubkey_hex(&party_k1.public()),
        registrar: "REG-1".into(),
        sig_set: vec![],
    };
    ledger
        .apply_entry(
            &LedgerEntry {
                time: "2026-01-01T01:00:00Z".into(),
                record: sign_obj_without(
                    serde_json::to_value(&reg_p1).unwrap(),
                    "party",
                    &["sig_set"],
                    &[&reg_sk, &party_k1],
                ),
            },
            &KeyResolver::default(),
        )
        .unwrap();

    // Unconfirmed rekey pk1 -> pk2 at 02:00:00Z (effective at 03:00:00Z).
    let rekey_2 = PartyRecord {
        key: pubkey_hex(&party_k2.public()),
        ..reg_p1.clone()
    };
    ledger
        .apply_entry(
            &LedgerEntry {
                time: "2026-01-01T02:00:00Z".into(),
                record: sign_obj_without(
                    serde_json::to_value(&rekey_2).unwrap(),
                    "party",
                    &["sig_set"],
                    &[&reg_sk, &party_k2],
                ),
            },
            &KeyResolver::default(),
        )
        .unwrap();

    let dummy_digest = format!("sha256:{}", sha256_hex(b"facts-sm"));
    let dummy_fid = format!("sha256:{}", sha256_hex(b"fact-1"));
    let dummy_trace = format!("sha256:{}", sha256_hex(b"trace-1"));

    // At 02:59:59Z, pk2 is NOT active yet; pk1 IS active -> E0 case with dispute_window=0 immediately final!
    let case_e0 = CaseRecord {
        schema: "osg.case/1".into(),
        case_id: "CASE-E0".into(),
        charter_id: "SM-NUM".into(),
        opened_by: "party".into(),
        party: "REG-1/acme".into(),
        as_of_date: "2026-01-01".into(),
        facts_digest: dummy_digest.clone(),
        fact_ids: vec![dummy_fid.clone()],
        auto_judgment: Some(AutoJudgmentAttachment {
            mode: "automatic".into(),
            execution_class: "E0".into(),
            outcome: Some("100000.00".into()),
            trace_digest: dummy_trace.clone(),
            escalation_reasons: vec![],
            notarization: Some(notarize(&party_k1, &dummy_trace, "receipt", "2026-01-01T02:59:59Z")),
        }),
        sig_set: vec![],
    };
    assert!(ledger
        .apply_entry(
            &LedgerEntry {
                time: "2026-01-01T02:59:59Z".into(),
                record: sign_obj_without(
                    serde_json::to_value(&case_e0).unwrap(),
                    "case",
                    &["sig_set"],
                    &[&party_k2],
                ),
            },
            &KeyResolver::default(),
        )
        .is_err());
    ledger
        .apply_entry(
            &LedgerEntry {
                time: "2026-01-01T02:59:59Z".into(),
                record: sign_obj_without(
                    serde_json::to_value(&case_e0).unwrap(),
                    "case",
                    &["sig_set"],
                    &[&party_k1],
                ),
            },
            &KeyResolver::default(),
        )
        .unwrap();
    let st_e0 = ledger
        .status("CASE-E0", parse_utc_timestamp("2026-01-01T02:59:59Z").unwrap())
        .unwrap();
    assert_eq!(st_e0.stage, "final");
    assert_eq!(st_e0.finality_mode.as_deref(), Some("automatic"));

    // At 03:10:00Z (after pk2 became active at 03:00:00Z), submit second unconfirmed rekey -> pk3 (effective 04:10:00Z).
    let rekey_3 = PartyRecord {
        key: pubkey_hex(&party_k3.public()),
        ..reg_p1
    };
    ledger
        .apply_entry(
            &LedgerEntry {
                time: "2026-01-01T03:10:00Z".into(),
                record: sign_obj_without(
                    serde_json::to_value(&rekey_3).unwrap(),
                    "party",
                    &["sig_set"],
                    &[&reg_sk, &party_k3],
                ),
            },
            &KeyResolver::default(),
        )
        .unwrap();

    // At 03:20:00Z, pk2 MUST still be active and pk1 MUST fail!
    let case_num = CaseRecord {
        schema: "osg.case/1".into(),
        case_id: "CASE-NUM-PANEL".into(),
        charter_id: "SM-NUM".into(),
        opened_by: "party".into(),
        party: "REG-1/acme".into(),
        as_of_date: "2026-01-01".into(),
        facts_digest: dummy_digest.clone(),
        fact_ids: vec![dummy_fid.clone()],
        auto_judgment: Some(AutoJudgmentAttachment {
            mode: "escalated".into(),
            execution_class: "E0".into(),
            outcome: None,
            trace_digest: dummy_trace.clone(),
            escalation_reasons: vec!["insufficient_support_level".into()],
            notarization: None,
        }),
        sig_set: vec![],
    };
    assert!(
        ledger
            .apply_entry(
                &LedgerEntry {
                    time: "2026-01-01T03:20:00Z".into(),
                    record: sign_obj_without(
                        serde_json::to_value(&case_num).unwrap(),
                        "case",
                        &["sig_set"],
                        &[&party_k1],
                    ),
                },
                &KeyResolver::default(),
            )
            .is_err(),
        "stale pk1 must not resurrect during second pending rekey"
    );
    ledger
        .apply_entry(
            &LedgerEntry {
                time: "2026-01-01T03:20:00Z".into(),
                record: sign_obj_without(
                    serde_json::to_value(&case_num).unwrap(),
                    "case",
                    &["sig_set"],
                    &[&party_k2],
                ),
            },
            &KeyResolver::default(),
        )
        .unwrap();

    // 2. Numeric panel (4 operators) exact tolerance_bp boundary & numeric-equivalence decision check.
    let b1 = BeaconRoundRecord {
        schema: "osg.beacon/1".into(),
        network: "utopia-sm".into(),
        round: 10,
        value: sha256_hex(b"beacon-10"),
        sig: SignatureObj { alg: "ed25519".into(), key_id: String::new(), value: String::new() },
    };
    ledger
        .apply_entry(
            &LedgerEntry {
                time: "2026-01-01T03:21:00Z".into(),
                record: sign_obj_without(
                    serde_json::to_value(&b1).unwrap(),
                    "beacon",
                    &["sig"],
                    &[&beacon_sk],
                ),
            },
            &KeyResolver::default(),
        )
        .unwrap();
    // Non-monotonic beacon round (<= 10) rejected!
    let b_old = BeaconRoundRecord { round: 10, value: sha256_hex(b"b-dup"), ..b1.clone() };
    assert!(ledger
        .apply_entry(
            &LedgerEntry {
                time: "2026-01-01T03:21:05Z".into(),
                record: sign_obj_without(
                    serde_json::to_value(&b_old).unwrap(),
                    "beacon",
                    &["sig"],
                    &[&beacon_sk],
                ),
            },
            &KeyResolver::default(),
        )
        .is_err());

    let op_outcomes = [
        ("OP-1", &op1, "100000.00"),
        ("OP-2", &op2, "100000.00"),
        ("OP-3", &op3, "105000.00"), // exact +500bp -> inside tolerance!
        ("OP-4", &op4, "105000.01"), // +500.01bp -> outside tolerance!
    ];
    for (op_id, op_sk, out_val) in op_outcomes {
        let mut pr = PanelRunRecord {
            schema: "osg.panel-run/1".into(),
            case_id: "CASE-NUM-PANEL".into(),
            level: 1,
            operator_id: op_id.into(),
            input_digest: dummy_digest.clone(),
            salt: None,
        inference_proof_ids: vec![],
        runs: vec![ModelRunItem {
                model_id: "m1".into(),
                model_digest: model_digest.clone(),
                outcome: out_val.into(),
                reasons_digest: format!("sha256:{}", sha256_hex(out_val.as_bytes())),
            }],
            sig: SignatureObj { alg: "ed25519".into(), key_id: String::new(), value: String::new() },
            notarization: notarize(op_sk, &dummy_digest, "panel_run", "2026-01-01T03:22:00Z"),
        };
        let mut prv = serde_json::to_value(&pr).unwrap();
        prv.as_object_mut().unwrap().remove("sig");
        prv.as_object_mut().unwrap().remove("notarization");
        let rid = domain_digest("osg", "panel-run", &prv).unwrap();
        pr.sig = SignatureObj::sign(op_sk, "osg", DOMAIN_SIG, &rid);
        ledger
            .apply_entry(
                &LedgerEntry {
                    time: "2026-01-01T03:22:00Z".into(),
                    record: serde_json::to_value(&pr).unwrap(),
                },
                &KeyResolver::default(),
            )
            .unwrap();
    }

    let st_panel = ledger
        .status("CASE-NUM-PANEL", parse_utc_timestamp("2026-01-01T03:25:00Z").unwrap())
        .unwrap();
    let jv = &st_panel.judgments[0];
    assert_eq!(jv.aggregate.as_deref(), Some("100000.00"));
    let op3_v = jv.runs.iter().find(|r| r.operator_id == "OP-3").unwrap();
    let op4_v = jv.runs.iter().find(|r| r.operator_id == "OP-4").unwrap();
    assert_eq!(op3_v.outside_tolerance, Some(false), "exact 500bp boundary must stay inside tolerance");
    assert_eq!(op4_v.outside_tolerance, Some(true), "500bp + 1 cent must be outside tolerance");

    // Whitespace-only deviation reasons rejected; numeric-equivalent "100000" matches "100000.00" with NO deviation!
    let ws_dev = DecisionRecord {
        schema: "osg.decision/1".into(),
        case_id: "CASE-NUM-PANEL".into(),
        level: 1,
        outcome: "99999.99".into(),
        reasons: "Departure".into(),
        cited_provisions: vec![],
        deviation: Some(DeviationSpec { reasons: "   ".into() }),
        sig_set: vec![],
        notarization: None,
    };
    assert!(ledger
        .apply_entry(
            &LedgerEntry {
                time: "2026-01-01T03:30:00Z".into(),
                record: sign_obj_without(
                    serde_json::to_value(&ws_dev).unwrap(),
                    "decision",
                    &["sig_set", "notarization"],
                    &[&auth1_k1, &auth1_k2],
                ),
            },
            &KeyResolver::default(),
        )
        .is_err());

    let eq_dec = DecisionRecord {
        schema: "osg.decision/1".into(),
        case_id: "CASE-NUM-PANEL".into(),
        level: 1,
        outcome: "100000".into(), // numerically identical to "100000.00"
        reasons: "Follows panel median.".into(),
        cited_provisions: vec![],
        deviation: None,
        sig_set: vec![],
        notarization: None,
    };
    ledger
        .apply_entry(
            &LedgerEntry {
                time: "2026-01-01T03:30:00Z".into(),
                record: sign_obj_without(
                    serde_json::to_value(&eq_dec).unwrap(),
                    "decision",
                    &["sig_set", "notarization"],
                    &[&auth1_k1, &auth1_k2],
                ),
            },
            &KeyResolver::default(),
        )
        .unwrap();

    // 3. Multi-sig authority (2-of-2) CANNOT bypass threshold with single-sig osg.challenge/1!
    let case_cat = CaseRecord {
        schema: "osg.case/1".into(),
        case_id: "CASE-CAT-CHAL".into(),
        charter_id: "SM-CAT".into(),
        opened_by: "party".into(),
        party: "REG-1/acme".into(),
        as_of_date: "2026-01-01".into(),
        facts_digest: dummy_digest.clone(),
        fact_ids: vec![dummy_fid],
        auto_judgment: Some(AutoJudgmentAttachment {
            mode: "automatic".into(),
            execution_class: "E3".into(),
            outcome: Some("grant".into()),
            trace_digest: dummy_trace.clone(),
            escalation_reasons: vec![],
            notarization: Some(notarize(&party_k3, &dummy_trace, "receipt", "2026-01-01T04:15:00Z")),
        }),
        sig_set: vec![],
    };
    // At 04:15:00Z, party_k3 is now active!
    ledger
        .apply_entry(
            &LedgerEntry {
                time: "2026-01-01T04:15:00Z".into(),
                record: sign_obj_without(
                    serde_json::to_value(&case_cat).unwrap(),
                    "case",
                    &["sig_set"],
                    &[&party_k3],
                ),
            },
            &KeyResolver::default(),
        )
        .unwrap();

    let bad_multisig_chal = ChallengeRecord {
        schema: "osg.challenge/1".into(),
        case_id: "CASE-CAT-CHAL".into(),
        grounds: "factual_dispute".into(),
        evidence_digest: None,
        challenger: "AGENCY-2OF2".into(),
        sig: SignatureObj { alg: "ed25519".into(), key_id: String::new(), value: String::new() },
    };
    assert!(
        ledger
            .apply_entry(
                &LedgerEntry {
                    time: "2026-01-01T04:20:00Z".into(),
                    record: sign_obj_without(
                        serde_json::to_value(&bad_multisig_chal).unwrap(),
                        "challenge",
                        &["sig"],
                        &[&auth1_k1],
                    ),
                },
                &KeyResolver::default(),
            )
            .is_err(),
        "2-of-2 authority must not file single-sig challenge"
    );

    // Party files challenge inside window -> triggers categorical majority panel (2 operators -> tie = split).
    let ok_chal = ChallengeRecord {
        challenger: "party".into(),
        ..bad_multisig_chal
    };
    ledger
        .apply_entry(
            &LedgerEntry {
                time: "2026-01-01T04:20:00Z".into(),
                record: sign_obj_without(
                    serde_json::to_value(&ok_chal).unwrap(),
                    "challenge",
                    &["sig"],
                    &[&party_k3],
                ),
            },
            &KeyResolver::default(),
        )
        .unwrap();

    let b2 = BeaconRoundRecord {
        schema: "osg.beacon/1".into(),
        network: "utopia-sm".into(),
        round: 11,
        value: sha256_hex(b"beacon-11"),
        sig: SignatureObj { alg: "ed25519".into(), key_id: String::new(), value: String::new() },
    };
    ledger
        .apply_entry(
            &LedgerEntry {
                time: "2026-01-01T04:21:00Z".into(),
                record: sign_obj_without(
                    serde_json::to_value(&b2).unwrap(),
                    "beacon",
                    &["sig"],
                    &[&beacon_sk],
                ),
            },
            &KeyResolver::default(),
        )
        .unwrap();

    let st_cat = ledger
        .status("CASE-CAT-CHAL", parse_utc_timestamp("2026-01-01T04:22:00Z").unwrap())
        .unwrap();
    let drawn2 = &st_cat.judgments[0].panel;
    assert_eq!(drawn2.len(), 2);
    let key_for = |id: &str| match id {
        "OP-1" => &op1,
        "OP-2" => &op2,
        "OP-3" => &op3,
        _ => &op4,
    };
    for (idx, op_id) in drawn2.iter().enumerate() {
        let out_str = if idx == 0 { "grant" } else { "deny" };
        let op_sk = key_for(op_id);
        let mut pr = PanelRunRecord {
            schema: "osg.panel-run/1".into(),
            case_id: "CASE-CAT-CHAL".into(),
            level: 1,
            operator_id: op_id.clone(),
            input_digest: dummy_digest.clone(),
            salt: None,
        inference_proof_ids: vec![],
        runs: vec![ModelRunItem {
                model_id: "m1".into(),
                model_digest: model_digest.clone(),
                outcome: out_str.into(),
                reasons_digest: format!("sha256:{}", sha256_hex(out_str.as_bytes())),
            }],
            sig: SignatureObj { alg: "ed25519".into(), key_id: String::new(), value: String::new() },
            notarization: notarize(op_sk, &dummy_digest, "panel_run", "2026-01-01T04:23:00Z"),
        };
        let mut prv = serde_json::to_value(&pr).unwrap();
        prv.as_object_mut().unwrap().remove("sig");
        prv.as_object_mut().unwrap().remove("notarization");
        let rid = domain_digest("osg", "panel-run", &prv).unwrap();
        pr.sig = SignatureObj::sign(op_sk, "osg", DOMAIN_SIG, &rid);
        ledger
            .apply_entry(
                &LedgerEntry {
                    time: "2026-01-01T04:23:00Z".into(),
                    record: serde_json::to_value(&pr).unwrap(),
                },
                &KeyResolver::default(),
            )
            .unwrap();
    }
    let st_split = ledger
        .status("CASE-CAT-CHAL", parse_utc_timestamp("2026-01-01T04:25:00Z").unwrap())
        .unwrap();
    assert_eq!(st_split.judgments[0].aggregate.as_deref(), Some("split"));

    // Appeal after appeal_by on CASE-NUM-PANEL must fail (decided at 03:30:00Z, appeal_by = 04:30:00Z).
    let late_appeal = AppealRecord {
        schema: "osg.appeal/1".into(),
        case_id: "CASE-NUM-PANEL".into(),
        from_level: 1,
        grounds: "Late appeal".into(),
        sig: SignatureObj { alg: "ed25519".into(), key_id: String::new(), value: String::new() },
    };
    assert!(ledger
        .apply_entry(
            &LedgerEntry {
                time: "2026-01-01T04:30:00Z".into(),
                record: sign_obj_without(
                    serde_json::to_value(&late_appeal).unwrap(),
                    "appeal",
                    &["sig"],
                    &[&party_k3],
                ),
            },
            &KeyResolver::default(),
        )
        .is_err());
}

#[test]
fn torture_08_wasm_handlers_reject_malformed_and_match_fixtures() {
    // Verify all 4 Wasm handlers reject non-UTF-8, floats, deep nesting, and unknown fields cleanly.
    let bad_payloads: &[&[u8]] = &[
        &[0xff, 0xfe],
        b"{\"x\": 1.25}",
        b"{\"unknown_field\": 1}",
        b"{}",
    ];
    for p in bad_payloads {
        assert!(handle_verify_notarization(p).is_err());
        assert!(handle_verify_portal_facts(p).is_err());
        assert!(handle_evaluate_auto_judgment(p).is_err());
        assert!(handle_replay_decision_ledger(p).is_err());
    }

    // Verify all 4 committed Utopia fixtures execute cleanly through the Wasm handlers.
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("utopia_decisions");
    let nr = fs::read(dir.join("notarization_request.json")).unwrap();
    let pr = fs::read(dir.join("portal_facts_request.json")).unwrap();
    let ar = fs::read(dir.join("auto_judgment_request.json")).unwrap();
    let lr = fs::read(dir.join("ledger_replay_request.json")).unwrap();

    let n_out: Value = serde_json::from_str(&handle_verify_notarization(&nr).unwrap()).unwrap();
    assert_eq!(n_out["policy_passed"], json!(true));
    assert_eq!(n_out["trust_level"], json!(4));

    let p_out: Value = serde_json::from_str(&handle_verify_portal_facts(&pr).unwrap()).unwrap();
    assert_eq!(p_out["facts"]["entity_class"], json!("standard"));

    let a_out: Value = serde_json::from_str(&handle_evaluate_auto_judgment(&ar).unwrap()).unwrap();
    assert_eq!(a_out["mode"], json!("automatic"));
    assert_eq!(a_out["outcome"], json!("135000.00"));

    let l_out: Value = serde_json::from_str(&handle_replay_decision_ledger(&lr).unwrap()).unwrap();
    assert_eq!(l_out["statuses"][0]["stage"], json!("final"));
}

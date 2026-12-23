// SPDX-License-Identifier: Apache-2.0
//! Adversarial torture & end-to-end unison integration test suite across ALL 5 Dover Labs
//! sibling rails (`osg-engine`, `envelope`, `envelope-jev`, `rito`, `rp`, `cem-core`) and
//! the 5 new OSG governance layers:
//! 1. AI Model Weight Manifests + Chain Anchors + TEE/ASIC + CEM Matched GPU-Seconds
//! 2. Separation of Powers + Model-Family Diversity + Rito VSet Committee Draws
//! 3. Commit-Reveal Anti-Corruption + Objective Fault Proofs (Equivocation/NonReveal/Liveness/WeightMismatch)
//! 4. Honest-Minority Shield Invariant (zero slashing on honest split/dissent/court override)
//! 5. Anti-Drift (RuleDiff `rp::interp` floor monotonicity + golden suite) & Anti-Rift Schism Alerts
//! 6. Post-Normative Law Performance Vectors + Review/Sunset Triggers + Counterfactual RuleDiff Simulator

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use envelope::digest::{Domain, Id};
use envelope::json::{obj as env_obj, Value as EnvValue};
use envelope::merkle as env_merkle;
use envelope::tlog::{Log as EnvLog, Witness as EnvWitness};
use envelope_jev::asic::{encode_cert_chain_der, ATTESTATION_TYPE as TYPE_HARDWIRED_ASIC};
use osg_assurance::{
    b64_encode, cosign_subject, domain_digest, env_to_serde, hex_encode, parse_utc_timestamp,
    pubkey_hex, sha256_bytes, sha256_hex, sig_message, verify_inference_proof,
    verify_model_manifest, AnchorEntry, AssurancePolicy, AttestationEntry, AttestationPolicy,
    CemComputeEvidence, ChainAnchorReceipt, CosignerPolicy, InferenceProof, KeyResolver, LogPolicy,
    ModelManifest, Notarization, SecretKey, SignatureObj, StackPin, StorageLocator,
    DOMAIN_ENCLAVE, DOMAIN_SIG,
};
use osg_decisions::{
    compute_panel_commit_digest, draw_diverse_panel, evaluate_auto_judgment, AuthoritySpec,
    AutoJudgmentAttachment, AutoJudgmentConfig, AutoJudgmentRequest, BeaconRoundRecord, BeaconSpec,
    BundleDocument, BundleFiles, BundleVersionEntry, CaseRecord, Charter, CharterLevel,
    CourtOrderRecord, DecisionLedger, DecisionRecord, DeviationSpec, GenesisRecord,
    JudgmentPanelConfig, LedgerEntry, ModelRunItem, OperatorSpec, OutcomeSpace, PanelCommitRecord,
    PanelRunRecord, PartyRecord, PinnedModel, SeparationPolicy, SilenceRule,
};
use osg_decisions_wasm::{
    handle_evaluate_antidrift_rift, handle_evaluate_auto_judgment, handle_evaluate_postnorm,
    handle_replay_decision_ledger, handle_simulate_amendment, handle_verify_model_proof,
    handle_verify_notarization, handle_verify_portal_facts,
};
use osg_governance::{
    aggregate_law_vectors, evaluate_antidrift_and_rift, evaluate_postnorm_policy,
    simulate_amendment_counterfactual, CaseOutcomeSnapshot, CounterfactualRequest, GoldenCase,
    HistoricalCaseInput, PostNormPolicy, RiftEvalRequest, RiftTelemetrySample, RiftThresholds,
    RuleBundleFiles, RuleBundleVersion,
};
use osg_portals::{Portal, PortalFact, PublisherSpec};
use rp::interp::{build_signed_diff, build_signed_layer, GateThresholds};
use serde_json::{json, Value};

fn sk(label: &str) -> SecretKey {
    SecretKey::from_seed(&sha256_bytes(label.as_bytes()))
}

// --- Deterministic X.509 Ed25519 helpers for real `envelope-jev` hardwired-asic/1 verification ---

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
    der_seq(&[der_tlv(0x31, &attr)])
}

fn der_validity(nb: &str, na: &str) -> Vec<u8> {
    der_seq(&[der_tlv(0x17, nb.as_bytes()), der_tlv(0x17, na.as_bytes())])
}

fn der_ext(oid: &[u32], critical: bool, val: &[u8]) -> Vec<u8> {
    let mut parts = vec![der_oid(oid)];
    if critical {
        parts.push(der_tlv(0x01, &[0xff]));
    }
    parts.push(der_tlv(0x04, val));
    der_seq(&parts)
}

fn build_asic_chain(
    root_sk: &SecretKey,
    dev_sk: &SecretKey,
    mask_bytes: [u8; 32],
    fuses: u8,
) -> (Vec<u8>, Vec<u8>) {
    let alg = der_seq(&[der_oid(&[1, 3, 101, 112])]);
    let make_cert = |serial: u8,
                     issuer_cn: &str,
                     subject_cn: &str,
                     subj_pk: &[u8; 32],
                     iss_sk: &SecretKey,
                     is_ca: bool,
                     extra: Vec<Vec<u8>>| {
        let spki = der_seq(&[alg.clone(), der_bit_string(subj_pk)]);
        let ku_bits = if is_ca {
            vec![0x03, 0x02, 0x02, 0x04]
        } else {
            vec![0x03, 0x02, 0x07, 0x80]
        };
        let mut exts = vec![der_ext(&[2, 5, 29, 15], true, &ku_bits)];
        if is_ca {
            exts.push(der_ext(
                &[2, 5, 29, 19],
                true,
                &der_seq(&[der_tlv(0x01, &[0xff])]),
            ));
        }
        exts.extend(extra);
        let tbs = der_seq(&[
            der_tlv(0xa0, &der_tlv(0x02, &[0x02])),
            der_tlv(0x02, &[serial]),
            alg.clone(),
            der_name_cn(issuer_cn),
            der_validity("250101000000Z", "300101000000Z"),
            der_name_cn(subject_cn),
            spki,
            der_tlv(0xa3, &der_seq(&exts)),
        ]);
        let sig = iss_sk.sign_raw(&tbs);
        der_seq(&[tbs, alg.clone(), der_bit_string(&sig)])
    };
    let root_der = make_cert(
        1,
        "Utopia Foundry Root CA",
        "Utopia Foundry Root CA",
        root_sk.public().raw(),
        root_sk,
        true,
        vec![],
    );
    let leaf_der = make_cert(
        2,
        "Utopia Foundry Root CA",
        "Utopia Jev Silicon 01",
        dev_sk.public().raw(),
        root_sk,
        false,
        vec![
            der_ext(&[1, 3, 6, 1, 3, 20261, 1], false, &mask_bytes),
            der_ext(&[1, 3, 6, 1, 3, 20261, 2], false, b"UTOPIA-SILICON-01"),
            der_ext(&[1, 3, 6, 1, 3, 20261, 3], false, &[fuses]),
        ],
    );
    let chain = encode_cert_chain_der(&[&root_der, &leaf_der]);
    (root_der, chain)
}

fn build_chain_anchor(chain_id: &str, tx_ref: &str, ids: &[&str], idx: usize, at: &str) -> ChainAnchorReceipt {
    let parsed: Vec<Id> = ids.iter().map(|s| Id::parse(s).unwrap()).collect();
    let domain = Domain::envelope();
    let root = env_merkle::counted_root(&domain, &parsed).unwrap();
    let proof = env_merkle::prove(&domain, &parsed, idx).unwrap();
    ChainAnchorReceipt {
        chain_id: chain_id.into(),
        tx_or_block_ref: tx_ref.into(),
        anchored_root: root.as_str().to_string(),
        leaf_index: proof.index,
        tree_size: proof.count,
        inclusion_proof: proof.path.iter().map(|h| hex_encode(h)).collect(),
        confirmed_at: at.into(),
    }
}

fn build_tlog_anchor(
    origin: &str,
    log_sk: &SecretKey,
    w1_sk: &SecretKey,
    w2_sk: &SecretKey,
    subject_id: &str,
    witness_ts: u64,
) -> (AnchorEntry, LogPolicy) {
    let mut log = EnvLog::new(origin, SecretKey::from_seed(&sha256_bytes(b"utopia-tlog-seed")));
    let _ = log_sk; // use deterministic key directly below
    let log_vk = log.vkey();
    let mut w1 = EnvWitness::new("utopia-witness-a", SecretKey::from_seed(&sha256_bytes(b"utopia-wit-1")), log_vk.clone());
    let mut w2 = EnvWitness::new("utopia-witness-b", SecretKey::from_seed(&sha256_bytes(b"utopia-wit-2")), log_vk.clone());
    let _ = (w1_sk, w2_sk);
    let idx = log.append(subject_id.as_bytes());
    let note0 = log.signed_checkpoint();
    let note1 = w1.cosign(&note0, &[], witness_ts).unwrap();
    let note2 = w2.cosign(&note1, &[], witness_ts + 2).unwrap();
    let proof = log.inclusion(idx, log.size());
    let entry = AnchorEntry {
        log_type: "envelope-log".into(),
        log_id: origin.into(),
        checkpoint: note2,
        leaf_index: idx,
        tree_size: log.size(),
        inclusion_proof: proof.iter().map(|p| hex_encode(p)).collect(),
    };
    let policy = LogPolicy {
        log_type: "envelope-log".into(),
        id: origin.into(),
        log_key: log_vk.encode(),
        witnesses: vec![w1.vkey().encode(), w2.vkey().encode()],
        witness_threshold: 2,
    };
    (entry, policy)
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

fn load_utopia_bundle_files() -> (BundleDocument, RuleBundleFiles) {
    let root = repo_root();
    let ut = root.join("engine/tests/fixtures/utopia");
    let jur = fs::read_to_string(ut.join("jurisdiction.json")).unwrap();
    let rule = fs::read_to_string(ut.join("rule.json")).unwrap();
    let constants = fs::read_to_string(ut.join("constants.jsonl")).unwrap();
    let forks = fs::read_to_string(ut.join("forks.jsonl")).unwrap();
    let evidence = fs::read_to_string(ut.join("evidence.jsonl")).unwrap();
    let provisions = fs::read_to_string(ut.join("provisions.jsonl")).unwrap();
    let mut versions_b = Vec::new();
    let mut versions_r = Vec::new();
    let mut entries: Vec<_> = fs::read_dir(ut.join("versions"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    entries.sort();
    for p in entries {
        if p.extension().and_then(|s| s.to_str()) == Some("json") {
            let name = p.file_name().unwrap().to_string_lossy().to_string();
            let content = fs::read_to_string(&p).unwrap();
            versions_b.push(BundleVersionEntry { name: name.clone(), content: content.clone() });
            versions_r.push(RuleBundleVersion { name, content });
        }
    }

    let mut b = BundleDocument {
        bundle_format_version: "0.1".into(),
        sha256: String::new(),
        files: BundleFiles {
            jurisdiction_json: jur.clone(),
            rule_json: rule.clone(),
            constants_jsonl: constants.clone(),
            forks_jsonl: forks.clone(),
            evidence_jsonl: evidence.clone(),
            provisions_jsonl: provisions.clone(),
            versions: versions_b,
        },
    };
    b.sha256 = b.compute_sha256();
    let rf = RuleBundleFiles {
        jurisdiction_json: jur,
        rule_json: rule,
        constants_jsonl: constants,
        forks_jsonl: forks,
        evidence_jsonl: evidence,
        provisions_jsonl: provisions,
        versions: versions_r,
    };
    (b, rf)
}

fn build_verified_model_and_proof() -> (ModelManifest, InferenceProof, AssurancePolicy, KeyResolver) {
    let publisher_sk = sk("utopia-model-publisher");
    let operator_sk = sk("utopia-model-operator");
    let cosigner_sk = sk("utopia-model-cosigner");
    let root_sk = sk("utopia-asic-root");
    let dev_sk = sk("utopia-asic-dev");
    let mask_bytes = sha256_bytes(b"utopia-jev-mask-v1");
    let mask_meas = format!("asic:sha256:{}", hex_encode(&mask_bytes));
    let (root_der, chain_der) = build_asic_chain(&root_sk, &dev_sk, mask_bytes, 0x07);

    let shard0 = format!("sha256:{}", sha256_hex(b"utopia-q4-weights-shard-0"));
    let shard1 = format!("sha256:{}", sha256_hex(b"utopia-q4-weights-shard-1"));
    let shards = vec![shard0, shard1];
    let weights_root = ModelManifest::compute_weights_root(&shards).unwrap();

    let mut manifest = ModelManifest {
        schema: "osg.model-manifest/1".into(),
        manifest_id: String::new(),
        model_id: "utopia-judge-q4".into(),
        model_family: "family-alpha".into(),
        architecture_id: "jev-transformer-7b-det".into(),
        quantization: "jev-q4".into(),
        deterministic_seed: 42,
        chunk_size_bytes: 67_108_864,
        total_bytes: 134_217_728,
        shard_digests: shards,
        weights_merkle_root: weights_root.clone(),
        storage_locators: vec![
            StorageLocator {
                scheme: "ipfs".into(),
                locator: "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi".into(),
            },
            StorageLocator {
                scheme: "arweave".into(),
                locator: "ar://utopia-judge-q4-v1".into(),
            },
        ],
        anchor_receipts: vec![],
        allowed_measurements: vec![mask_meas.clone()],
        sig_set: vec![],
    };
    manifest.manifest_id = manifest.compute_manifest_id().unwrap();
    manifest.sig_set = vec![SignatureObj::sign(&publisher_sk, "osg", DOMAIN_SIG, &manifest.manifest_id)];
    manifest.anchor_receipts = vec![build_chain_anchor(
        "ledger:mainnet",
        "tx:0x99a1utopia01",
        &[&manifest.manifest_id],
        0,
        "2026-06-01T12:00:00Z",
    )];

    let input_digest = format!("sha256:{}", sha256_hex(b"utopia-facts-snapshot-001"));
    let output_digest = format!("sha256:{}", sha256_hex(b"utopia-outcome-pay-full"));
    let evaluated_at = "2026-06-02T10:00:00Z".to_string();
    let eval_epoch = parse_utc_timestamp(&evaluated_at).unwrap() as u64;

    let mut proof = InferenceProof {
        schema: "osg.inference-proof/1".into(),
        proof_id: String::new(),
        model_manifest_id: manifest.manifest_id.clone(),
        weights_merkle_root: weights_root,
        input_digest,
        output_digest,
        execution_class: "E3".into(),
        evaluated_at: evaluated_at.clone(),
        notarization: Notarization {
            schema: "osg.notarization/1".into(),
            subject_id: String::new(),
            subject_kind: "inference_proof".into(),
            notarized_at: evaluated_at.clone(),
            signers: vec![],
            stack: Some(StackPin {
                engine_wasm_sha256: None,
                bundle_sha256: None,
                model_digest: Some(manifest.manifest_id.clone()),
                input_refs: vec![],
            }),
            anchors: vec![],
            attestations: vec![],
            cosignatures: vec![],
            chain_anchors: vec![],
        },
        cem_unit: Some(CemComputeEvidence {
            profile_id: "h100-sxm-8x-dedicated".into(),
            delivery_set: vec!["gpu-count".into(), "gpu-model".into(), "sm-clock-busy".into()],
            gpus_per_node: 8,
            nodes: 1,
            window_seconds: 60,
            matched_gpu_seconds: 480,
            status: "matched".into(),
            source_classes: vec!["hardware-attested".into()],
            finality_epoch: eval_epoch - 10,
        }),
        sig: SignatureObj {
            alg: "ed25519".into(),
            key_id: String::new(),
            value: String::new(),
        },
    };
    proof.proof_id = proof.compute_proof_id().unwrap();
    proof.sig = SignatureObj::sign(&operator_sk, "osg", DOMAIN_SIG, &proof.proof_id);

    let (tlog_anchor, log_pol) = build_tlog_anchor(
        "utopia.doverlabs.xyz/tlog",
        &sk("log"),
        &sk("w1"),
        &sk("w2"),
        &proof.proof_id,
        eval_epoch,
    );
    let enclave_sig = dev_sk.sign_raw(&sig_message("envelope", DOMAIN_ENCLAVE, &proof.proof_id));
    proof.notarization.subject_id = proof.proof_id.clone();
    proof.notarization.signers = vec![SignatureObj::sign(&operator_sk, "osg", DOMAIN_SIG, &proof.proof_id)];
    proof.notarization.anchors = vec![tlog_anchor];
    proof.notarization.chain_anchors = vec![build_chain_anchor(
        "ledger:mainnet",
        "tx:0x99a1utopia02",
        &[&proof.proof_id],
        0,
        &evaluated_at,
    )];
    proof.notarization.attestations = vec![AttestationEntry {
        schema: "envelope.attestation/1".into(),
        att_type: TYPE_HARDWIRED_ASIC.into(),
        subject: proof.proof_id.clone(),
        binding: "enclave-key".into(),
        evidence: b64_encode(&chain_der),
        enclave_sig: Some(b64_encode(&enclave_sig)),
    }];
    proof.notarization.cosignatures = vec![cosign_subject(&cosigner_sk, &proof.proof_id)];

    let policy = AssurancePolicy {
        schema: "osg.assurance-policy/1".into(),
        policy_id: "utopia-model-l4".into(),
        min_level: Some(2),
        require: vec!["signed".into(), "anchored".into(), "attested".into(), "cosigned".into()],
        logs: vec![log_pol],
        log_threshold: 2, // requires BOTH witnessed tlog AND on-chain receipt!
        attestations: vec![AttestationPolicy {
            att_type: TYPE_HARDWIRED_ASIC.into(),
            measurements: vec![mask_meas],
            max_age_seconds: 86_400,
            trusted_roots_b64: vec![b64_encode(&root_der)],
        }],
        cosigners: CosignerPolicy {
            keys: vec![pubkey_hex(&cosigner_sk.public())],
            threshold: 1,
        },
        allowed_engine_digests: vec![],
        allowed_bundle_digests: vec![],
        allowed_model_digests: vec![manifest.manifest_id.clone()],
        accepted_chains: vec!["ledger:mainnet".into()],
        require_cem_hardware_attested: true,
    };

    let mut keys = KeyResolver::new();
    keys.insert(publisher_sk.public());
    keys.insert(operator_sk.public());
    keys.insert(cosigner_sk.public());
    (manifest, proof, policy, keys)
}

#[test]
fn unison_t1_model_weights_tee_cem_and_chain_anchor_torture() {
    let (manifest, proof, policy, keys) = build_verified_model_and_proof();
    let mrep = verify_model_manifest(&manifest, &keys, &policy.accepted_chains);
    assert!(mrep.valid, "manifest failed: {:?}", mrep.errors);
    let irep = verify_inference_proof(&proof, &manifest, &policy, &keys);
    assert!(irep.valid, "inference proof failed: {:?}", irep.errors);
    assert_eq!(irep.matched_gpu_seconds, Some(480));
    assert!(irep.limitations.len() >= 8); // 4 Envelope + 4 CEM mandatory limitations!

    // Attack 1: flip 1 weight shard digest -> counted Merkle root fails closed.
    let mut bad_m = manifest.clone();
    bad_m.shard_digests[0] = format!("sha256:{}", sha256_hex(b"poisoned-shard"));
    assert!(!verify_model_manifest(&bad_m, &keys, &policy.accepted_chains).valid);

    // Attack 2: CEM status = "unobserved" -> cem-core UnobservedCannotSettleAlone fails closed.
    let mut unobs = proof.clone();
    unobs.cem_unit.as_mut().unwrap().status = "unobserved".into();
    let r_unobs = verify_inference_proof(&unobs, &manifest, &policy, &keys);
    assert!(!r_unobs.valid);
    assert!(r_unobs.errors.iter().any(|e| e.contains("UnobservedCannotSettleAlone")));

    // Attack 3: CEM guest-observed only under require_cem_hardware_attested=true -> fails closed.
    let mut guest = proof.clone();
    guest.cem_unit.as_mut().unwrap().source_classes = vec!["guest-observed".into()];
    let r_guest = verify_inference_proof(&guest, &manifest, &policy, &keys);
    assert!(!r_guest.valid);
    assert!(r_guest.errors.iter().any(|e| e.contains("UnacceptedSourceClass")));

    // Attack 4: Tampered weights_merkle_root on inference proof -> fails closed.
    let mut bad_w = proof.clone();
    bad_w.weights_merkle_root = format!("sha256:{}", sha256_hex(b"other-weights"));
    assert!(!verify_inference_proof(&bad_w, &manifest, &policy, &keys).valid);

    // Wasm ABI parity for verify_model_proof_abi!
    let wasm_req = json!({
        "manifest": manifest,
        "proof": proof,
        "policy": policy,
        "keys_hex": [
            pubkey_hex(&sk("utopia-model-publisher").public()),
            pubkey_hex(&sk("utopia-model-operator").public()),
            pubkey_hex(&sk("utopia-model-cosigner").public()),
        ],
    });
    let wasm_out = handle_verify_model_proof(wasm_req.to_string().as_bytes()).unwrap();
    let parsed: Value = serde_json::from_str(&wasm_out).unwrap();
    assert_eq!(parsed["valid"], true);
    assert_eq!(parsed["matched_gpu_seconds"], 480);
}

#[test]
fn unison_t2_separation_of_powers_model_diversity_and_rito_vset_draw() {
    let auth_sk = sk("sep-auth");
    let reg_sk = sk("sep-reg");
    let op1_sk = sk("sep-op1");
    let op2_sk = sk("sep-op2");
    let op3_sk = sk("sep-op3");
    let op4_sk = sk("sep-op4");
    let beacon_sk = sk("sep-beacon");
    let portal_sk = sk("sep-portal");
    let cosig_sk = sk("sep-cosig");

    let (_, log_pol) = build_tlog_anchor(
        "utopia.doverlabs.xyz/tlog",
        &sk("log"),
        &sk("w1"),
        &sk("w2"),
        &format!("sha256:{}", sha256_hex(b"x")),
        1780000000,
    );
    let pol = AssurancePolicy {
        schema: "osg.assurance-policy/1".into(),
        policy_id: "sep-pol".into(),
        min_level: Some(0),
        require: vec!["signed".into()],
        logs: vec![log_pol],
        log_threshold: 0,
        attestations: vec![],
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
    let pol_d = pol.digest().unwrap();

    let make_charter = |models: Vec<PinnedModel>, min_f: Option<usize>, max_bp: Option<u64>| Charter {
        schema: "osg.charter/1".into(),
        charter_id: "UT-SEP-1".into(),
        jurisdiction_id: "utopia".into(),
        rule_id: "utopia-tax-2026".into(),
        bundle_sha256: sha256_hex(b"b"),
        engine_wasm_sha256: sha256_hex(b"e"),
        required_portals: BTreeMap::from([("income".into(), "utopia-rev".into())]),
        assurance_policy_digest: pol_d.clone(),
        outcomes: OutcomeSpace::Categorical {
            categorical: vec!["pay_full".into(), "pay_reduced".into()],
        },
        auto_judgment: AutoJudgmentConfig {
            enabled: true,
            execution_class: "E3".into(),
            min_support_level: 3,
            block_on_contested: true,
            block_on_court_flag: vec!["suspension".into()],
            dispute_window_seconds: 3600,
            escalation_level: 1,
        },
        levels: vec![CharterLevel {
            level: 1,
            authority_id: "AUTH-1".into(),
            role: "court".into(),
            decide_within_seconds: 7200,
            on_silence: SilenceRule::Outcome { outcome: "pay_reduced".into() },
            appeal_within_seconds: None,
            can_emit_court_flag: true,
            can_close_fork: true,
            judgment_panel: Some(JudgmentPanelConfig {
                models,
                panel_size: 2,
                quorum: 2,
                run_within_seconds: 3600,
                commit_reveal_required: true,
                commit_within_seconds: Some(1800),
                max_share_per_model_family_bp: max_bp,
                min_model_families: min_f,
                aggregation: "majority".into(),
                tolerance_bp: None,
                require_run_attestation: false,
            }),
        }],
        separation_policy: Some(SeparationPolicy {
            enforce_disjoint_roles: true,
            max_share_per_group_bp: 5000,
            min_groups: 2,
            min_vendors: 2,
            min_sites: 2,
        }),
    };

    // Model family monopoly rejected!
    let mono_charter = make_charter(
        vec![
            PinnedModel {
                id: "m1".into(),
                digest: format!("sha256:{}", sha256_hex(b"m1")),
                model_family: Some("fam-a".into()),
            },
            PinnedModel {
                id: "m2".into(),
                digest: format!("sha256:{}", sha256_hex(b"m2")),
                model_family: Some("fam-a".into()),
            },
        ],
        Some(2),
        Some(5000),
    );
    assert!(mono_charter.validate(4).is_err());

    // Diverse model families pass!
    let diverse_charter = make_charter(
        vec![
            PinnedModel {
                id: "m1".into(),
                digest: format!("sha256:{}", sha256_hex(b"m1")),
                model_family: Some("fam-a".into()),
            },
            PinnedModel {
                id: "m2".into(),
                digest: format!("sha256:{}", sha256_hex(b"m2")),
                model_family: Some("fam-b".into()),
            },
        ],
        Some(2),
        Some(5000),
    );
    assert!(diverse_charter.validate(4).is_ok());

    // Separation-of-powers attack: reuse authority key as portal publisher -> REJECTED!
    let mut bad_gen = GenesisRecord {
        schema: "osg.genesis/1".into(),
        network: "utopia:sep".into(),
        created_at: "2026-06-01T00:00:00Z".into(),
        authorities: vec![AuthoritySpec {
            id: "AUTH-1".into(),
            keys: vec![pubkey_hex(&auth_sk.public())],
            threshold: 1,
        }],
        registrars: vec![AuthoritySpec {
            id: "REG-1".into(),
            keys: vec![pubkey_hex(&reg_sk.public())],
            threshold: 1,
        }],
        operators: vec![
            OperatorSpec {
                id: "OP-1".into(),
                keys: vec![pubkey_hex(&op1_sk.public())],
                group: Some("grp-north".into()),
                vendor: Some("nitro".into()),
                site: Some("site-a".into()),
            },
            OperatorSpec {
                id: "OP-2".into(),
                keys: vec![pubkey_hex(&op2_sk.public())],
                group: Some("grp-south".into()),
                vendor: Some("asic".into()),
                site: Some("site-b".into()),
            },
        ],
        beacon: BeaconSpec {
            scheme: "ed25519-chain".into(),
            public_key: pubkey_hex(&beacon_sk.public()),
        },
        portals: vec![Portal {
            schema: "osg.portal/1".into(),
            portal_id: "utopia-rev".into(),
            jurisdiction_id: "utopia".into(),
            stream_kind: "registry".into(),
            publishers: vec![PublisherSpec {
                id: "PUB-1".into(),
                keys: vec![pubkey_hex(&auth_sk.public())], // COLLUSION! Same key as AUTH-1!
                threshold: 1,
            }],
            fact_keys: vec!["income".into()],
            max_staleness_seconds: 3600,
            policy_digest: pol_d.clone(),
        }],
        assurance_policies: vec![pol.clone()],
        charters: vec![diverse_charter.clone()],
        rekey_delay_seconds: 3600,
        sig_set: vec![],
    };
    let mut ledger = DecisionLedger::new();
    let v = serde_json::to_value(&bad_gen).unwrap();
    let mut obj = v.as_object().unwrap().clone();
    obj.remove("sig_set");
    let gid = domain_digest("osg", "genesis", &Value::Object(obj)).unwrap();
    bad_gen.sig_set = vec![SignatureObj::sign(&auth_sk, "osg", DOMAIN_SIG, &gid)];
    let res = ledger.apply_entry(
        &LedgerEntry {
            time: "2026-06-01T00:00:00Z".into(),
            record: serde_json::to_value(&bad_gen).unwrap(),
        },
        &KeyResolver::new(),
    );
    assert!(res.is_err());
    assert!(res.unwrap_err().contains("separation-of-powers violation"));

    // Rito VSet draw enforces max_share_per_group_bp=5000 across 4 operators in 2 groups!
    let mut ops_map = BTreeMap::new();
    for (id, k, g, v, s) in [
        ("OP-1", &op1_sk, "grp-a", "nitro", "site-1"),
        ("OP-2", &op2_sk, "grp-a", "nitro", "site-1"),
        ("OP-3", &op3_sk, "grp-b", "asic", "site-2"),
        ("OP-4", &op4_sk, "grp-b", "asic", "site-2"),
    ] {
        ops_map.insert(
            id.to_string(),
            (
                OperatorSpec {
                    id: id.into(),
                    keys: vec![pubkey_hex(&k.public())],
                    group: Some(g.into()),
                    vendor: Some(v.into()),
                    site: Some(s.into()),
                },
                vec![k.public()],
            ),
        );
    }
    let sep = diverse_charter.separation_policy.as_ref().unwrap();
    let drawn = draw_diverse_panel(
        &ops_map,
        "CASE-SEP-1",
        1,
        &sha256_hex(b"utopia-beacon-vset"),
        2,
        Some(sep),
    )
    .unwrap();
    assert_eq!(drawn.len(), 2);
    let grp0 = ops_map[&drawn[0]].0.group.as_deref();
    let grp1 = ops_map[&drawn[1]].0.group.as_deref();
    assert_ne!(grp0, grp1, "rito VSet draw must enforce group cap");
    let _ = portal_sk;
}

#[test]
fn unison_t3_and_t4_commit_reveal_fault_proofs_and_honest_minority_shield() {
    let auth_sk = sk("cr-auth");
    let reg_sk = sk("cr-reg");
    let party_sk = sk("cr-party");
    let op1_sk = sk("cr-op1");
    let op2_sk = sk("cr-op2");
    let op3_sk = sk("cr-op3");
    let beacon_sk = sk("cr-beacon");
    let portal_sk = sk("cr-portal");
    let cosig_sk = sk("cr-cosig");

    let (_, log_pol) = build_tlog_anchor(
        "utopia.doverlabs.xyz/tlog",
        &sk("log"),
        &sk("w1"),
        &sk("w2"),
        &format!("sha256:{}", sha256_hex(b"y")),
        1780000000,
    );
    let pol = AssurancePolicy {
        schema: "osg.assurance-policy/1".into(),
        policy_id: "cr-pol".into(),
        min_level: Some(0),
        require: vec!["signed".into()],
        logs: vec![log_pol],
        log_threshold: 0,
        attestations: vec![],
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
    let pol_d = pol.digest().unwrap();
    let m1_d = format!("sha256:{}", sha256_hex(b"model-alpha"));
    let m2_d = format!("sha256:{}", sha256_hex(b"model-beta"));

    let charter = Charter {
        schema: "osg.charter/1".into(),
        charter_id: "UT-CR-1".into(),
        jurisdiction_id: "utopia".into(),
        rule_id: "utopia-tax-2026".into(),
        bundle_sha256: sha256_hex(b"b"),
        engine_wasm_sha256: sha256_hex(b"e"),
        required_portals: BTreeMap::from([("income".into(), "utopia-rev".into())]),
        assurance_policy_digest: pol_d.clone(),
        outcomes: OutcomeSpace::Categorical {
            categorical: vec!["pay_full".into(), "pay_reduced".into()],
        },
        auto_judgment: AutoJudgmentConfig {
            enabled: true,
            execution_class: "E3".into(),
            min_support_level: 3,
            block_on_contested: true,
            block_on_court_flag: vec!["suspension".into()],
            dispute_window_seconds: 3600,
            escalation_level: 1,
        },
        levels: vec![CharterLevel {
            level: 1,
            authority_id: "AUTH-1".into(),
            role: "court".into(),
            decide_within_seconds: 7200,
            on_silence: SilenceRule::Outcome { outcome: "pay_reduced".into() },
            appeal_within_seconds: None,
            can_emit_court_flag: true,
            can_close_fork: true,
            judgment_panel: Some(JudgmentPanelConfig {
                models: vec![
                    PinnedModel { id: "m-alpha".into(), digest: m1_d.clone(), model_family: Some("fam-a".into()) },
                    PinnedModel { id: "m-beta".into(), digest: m2_d.clone(), model_family: Some("fam-b".into()) },
                ],
                panel_size: 3,
                quorum: 2,
                run_within_seconds: 3600,
                commit_reveal_required: true,
                commit_within_seconds: Some(1800),
                max_share_per_model_family_bp: Some(5000),
                min_model_families: Some(2),
                aggregation: "majority".into(),
                tolerance_bp: None,
                require_run_attestation: false,
            }),
        }],
        separation_policy: Some(SeparationPolicy {
            enforce_disjoint_roles: true,
            max_share_per_group_bp: 5000,
            min_groups: 3,
            min_vendors: 2,
            min_sites: 2,
        }),
    };

    let sign_obj = |val: &mut Value, kind: &str, signer: &SecretKey, drop: &[&str]| {
        let mut m = val.as_object().unwrap().clone();
        for f in drop {
            m.remove(*f);
        }
        let d = domain_digest("osg", kind, &Value::Object(m)).unwrap();
        SignatureObj::sign(signer, "osg", DOMAIN_SIG, &d)
    };

    let mut gen = GenesisRecord {
        schema: "osg.genesis/1".into(),
        network: "utopia:cr".into(),
        created_at: "2026-06-01T00:00:00Z".into(),
        authorities: vec![AuthoritySpec {
            id: "AUTH-1".into(),
            keys: vec![pubkey_hex(&auth_sk.public())],
            threshold: 1,
        }],
        registrars: vec![AuthoritySpec {
            id: "REG-1".into(),
            keys: vec![pubkey_hex(&reg_sk.public())],
            threshold: 1,
        }],
        operators: vec![
            OperatorSpec {
                id: "OP-1".into(),
                keys: vec![pubkey_hex(&op1_sk.public())],
                group: Some("g1".into()),
                vendor: Some("nitro".into()),
                site: Some("s1".into()),
            },
            OperatorSpec {
                id: "OP-2".into(),
                keys: vec![pubkey_hex(&op2_sk.public())],
                group: Some("g2".into()),
                vendor: Some("asic".into()),
                site: Some("s2".into()),
            },
            OperatorSpec {
                id: "OP-3".into(),
                keys: vec![pubkey_hex(&op3_sk.public())],
                group: Some("g3".into()),
                vendor: Some("nitro".into()),
                site: Some("s3".into()),
            },
        ],
        beacon: BeaconSpec {
            scheme: "ed25519-chain".into(),
            public_key: pubkey_hex(&beacon_sk.public()),
        },
        portals: vec![Portal {
            schema: "osg.portal/1".into(),
            portal_id: "utopia-rev".into(),
            jurisdiction_id: "utopia".into(),
            stream_kind: "registry".into(),
            publishers: vec![PublisherSpec {
                id: "PUB-1".into(),
                keys: vec![pubkey_hex(&portal_sk.public())],
                threshold: 1,
            }],
            fact_keys: vec!["income".into()],
            max_staleness_seconds: 3600,
            policy_digest: pol_d.clone(),
        }],
        assurance_policies: vec![pol],
        charters: vec![charter],
        rekey_delay_seconds: 3600,
        sig_set: vec![],
    };
    let mut gv = serde_json::to_value(&gen).unwrap();
    gen.sig_set = vec![
        sign_obj(&mut gv, "genesis", &auth_sk, &["sig_set"]),
        sign_obj(&mut gv, "genesis", &reg_sk, &["sig_set"]),
        sign_obj(&mut gv, "genesis", &op1_sk, &["sig_set"]),
        sign_obj(&mut gv, "genesis", &op2_sk, &["sig_set"]),
        sign_obj(&mut gv, "genesis", &op3_sk, &["sig_set"]),
    ];

    let mut party = PartyRecord {
        schema: "osg.party/1".into(),
        network: "utopia:cr".into(),
        party_id: "citizen-01".into(),
        key: pubkey_hex(&party_sk.public()),
        registrar: "REG-1".into(),
        sig_set: vec![],
    };
    let mut pv = serde_json::to_value(&party).unwrap();
    party.sig_set = vec![
        sign_obj(&mut pv, "party", &reg_sk, &["sig_set"]),
        sign_obj(&mut pv, "party", &party_sk, &["sig_set"]),
    ];

    let facts_d = format!("sha256:{}", sha256_hex(b"facts-cr-1"));
    let mut case1 = CaseRecord {
        schema: "osg.case/1".into(),
        case_id: "CASE-CR-01".into(),
        charter_id: "UT-CR-1".into(),
        opened_by: "party".into(),
        party: "REG-1/citizen-01".into(),
        as_of_date: "2026-06-01".into(),
        facts_digest: facts_d.clone(),
        fact_ids: vec![format!("sha256:{}", sha256_hex(b"f1"))],
        auto_judgment: Some(AutoJudgmentAttachment {
            mode: "escalated".into(),
            execution_class: "E3".into(),
            outcome: None,
            trace_digest: format!("sha256:{}", sha256_hex(b"tr1")),
            escalation_reasons: vec!["contested_fork".into()],
            notarization: None,
        }),
        sig_set: vec![],
    };
    let mut cv = serde_json::to_value(&case1).unwrap();
    case1.sig_set = vec![sign_obj(&mut cv, "case", &party_sk, &["sig_set"])];

    let mut b1 = BeaconRoundRecord {
        schema: "osg.beacon/1".into(),
        network: "utopia:cr".into(),
        round: 1,
        value: sha256_hex(b"beacon-cr-1"),
        sig: SignatureObj { alg: "ed25519".into(), key_id: String::new(), value: String::new() },
    };
    let mut bv = serde_json::to_value(&b1).unwrap();
    b1.sig = sign_obj(&mut bv, "beacon", &beacon_sk, &["sig"]);

    let mk_runs = |o1: &str, o2: &str| {
        vec![
            ModelRunItem {
                model_id: "m-alpha".into(),
                model_digest: m1_d.clone(),
                outcome: o1.into(),
                reasons_digest: format!("sha256:{}", sha256_hex(b"r1")),
            },
            ModelRunItem {
                model_id: "m-beta".into(),
                model_digest: m2_d.clone(),
                outcome: o2.into(),
                reasons_digest: format!("sha256:{}", sha256_hex(b"r2")),
            },
        ]
    };

    let make_commit = |op_id: &str, op_sk: &SecretKey, salt: &str, runs: &[ModelRunItem]| {
        let cd = compute_panel_commit_digest("CASE-CR-01", 1, op_id, salt, runs).unwrap();
        let mut c = PanelCommitRecord {
            schema: "osg.panel-commit/1".into(),
            case_id: "CASE-CR-01".into(),
            level: 1,
            operator_id: op_id.into(),
            commit_digest: cd,
            sig: SignatureObj { alg: "ed25519".into(), key_id: String::new(), value: String::new() },
        };
        let mut v = serde_json::to_value(&c).unwrap();
        c.sig = sign_obj(&mut v, "panel-commit-record", op_sk, &["sig"]);
        c
    };

    let make_run = |op_id: &str, op_sk: &SecretKey, salt: &str, runs: Vec<ModelRunItem>| {
        let mut r = PanelRunRecord {
            schema: "osg.panel-run/1".into(),
            case_id: "CASE-CR-01".into(),
            level: 1,
            operator_id: op_id.into(),
            input_digest: facts_d.clone(),
            salt: Some(salt.into()),
            inference_proof_ids: vec![],
            runs,
            sig: SignatureObj { alg: "ed25519".into(), key_id: String::new(), value: String::new() },
            notarization: Notarization {
                schema: "osg.notarization/1".into(),
                subject_id: format!("sha256:{}", sha256_hex(b"dummy")),
                subject_kind: "panel_run".into(),
                notarized_at: "2026-06-01T00:35:00Z".into(),
                signers: vec![],
                stack: None,
                anchors: vec![],
                attestations: vec![],
                cosignatures: vec![],
                chain_anchors: vec![],
            },
        };
        let mut v = serde_json::to_value(&r).unwrap();
        r.sig = sign_obj(&mut v, "panel-run", op_sk, &["sig", "notarization"]);
        r
    };

    // Scenario A (Honest-Minority Shield): OP-1 & OP-2 vote pay_full, OP-3 honestly dissents pay_reduced!
    let r1 = mk_runs("pay_full", "pay_full");
    let r2 = mk_runs("pay_full", "pay_full");
    let r3 = mk_runs("pay_reduced", "pay_reduced"); // HONEST MINORITY!
    let s1 = sha256_hex(b"salt-1");
    let s2 = sha256_hex(b"salt-2");
    let s3 = sha256_hex(b"salt-3");

    let mut ledger = DecisionLedger::new();
    let entries = vec![
        LedgerEntry { time: "2026-06-01T00:00:00Z".into(), record: serde_json::to_value(&gen).unwrap() },
        LedgerEntry { time: "2026-06-01T00:01:00Z".into(), record: serde_json::to_value(&party).unwrap() },
        LedgerEntry { time: "2026-06-01T00:02:00Z".into(), record: serde_json::to_value(&case1).unwrap() },
        LedgerEntry { time: "2026-06-01T00:03:00Z".into(), record: serde_json::to_value(&b1).unwrap() },
        LedgerEntry { time: "2026-06-01T00:05:00Z".into(), record: serde_json::to_value(make_commit("OP-1", &op1_sk, &s1, &r1)).unwrap() },
        // Premature reveal while OP-2 and OP-3 haven't committed yet -> MUST REJECT!
        LedgerEntry { time: "2026-06-01T00:06:00Z".into(), record: serde_json::to_value(make_run("OP-1", &op1_sk, &s1, r1.clone())).unwrap() },
        LedgerEntry { time: "2026-06-01T00:07:00Z".into(), record: serde_json::to_value(make_commit("OP-2", &op2_sk, &s2, &r2)).unwrap() },
        LedgerEntry { time: "2026-06-01T00:08:00Z".into(), record: serde_json::to_value(make_commit("OP-3", &op3_sk, &s3, &r3)).unwrap() },
        // Now all 3 committed -> reveals accepted!
        LedgerEntry { time: "2026-06-01T00:10:00Z".into(), record: serde_json::to_value(make_run("OP-1", &op1_sk, &s1, r1.clone())).unwrap() },
        LedgerEntry { time: "2026-06-01T00:11:00Z".into(), record: serde_json::to_value(make_run("OP-2", &op2_sk, &s2, r2.clone())).unwrap() },
        LedgerEntry { time: "2026-06-01T00:12:00Z".into(), record: serde_json::to_value(make_run("OP-3", &op3_sk, &s3, r3.clone())).unwrap() },
    ];
    let outcomes = ledger.replay(&entries, &KeyResolver::new());
    for (i, o) in outcomes.iter().enumerate() {
        if i != 5 {
            assert!(o.accepted, "entry[{i}] ({}) rejected: {:?}", o.schema, o.reason);
        }
    }
    assert!(outcomes[4].accepted, "commit 1 accepted");
    assert!(!outcomes[5].accepted, "premature reveal MUST be rejected");
    assert!(outcomes[5].reason.as_deref().unwrap().contains("before commit window closed"));
    assert!(outcomes[8].accepted && outcomes[9].accepted && outcomes[10].accepted);

    let st = ledger.status("CASE-CR-01", parse_utc_timestamp("2026-06-01T01:30:00Z").unwrap()).unwrap();
    assert_eq!(st.judgments[0].aggregate.as_deref(), Some("pay_full"));
    // OP-3 dissented honestly -> differs == Some(true), yet ZERO fault proofs!
    assert!(st.judgments[0].runs.iter().any(|r| r.operator_id == "OP-3" && r.differs == Some(true)));
    assert!(st.fault_proofs.is_empty(), "HONEST-MINORITY SHIELD: minority dissent must NEVER produce a fault proof!");

    // Scenario B: Equivocation + NonReveal + LivenessOmission fault proofs!
    let mut ledger2 = DecisionLedger::new();
    let bad_commit_equiv = make_commit("OP-1", &op1_sk, &s1, &r3); // different runs than first commit!
    let entries2 = vec![
        LedgerEntry { time: "2026-06-01T00:00:00Z".into(), record: serde_json::to_value(&gen).unwrap() },
        LedgerEntry { time: "2026-06-01T00:01:00Z".into(), record: serde_json::to_value(&party).unwrap() },
        LedgerEntry { time: "2026-06-01T00:02:00Z".into(), record: serde_json::to_value(&case1).unwrap() },
        LedgerEntry { time: "2026-06-01T00:03:00Z".into(), record: serde_json::to_value(&b1).unwrap() },
        LedgerEntry { time: "2026-06-01T00:05:00Z".into(), record: serde_json::to_value(make_commit("OP-1", &op1_sk, &s1, &r1)).unwrap() },
        // OP-1 equivocates with a conflicting second commit!
        LedgerEntry { time: "2026-06-01T00:06:00Z".into(), record: serde_json::to_value(&bad_commit_equiv).unwrap() },
        // OP-2 commits but never reveals! OP-3 never even commits (liveness omission)!
        LedgerEntry { time: "2026-06-01T00:07:00Z".into(), record: serde_json::to_value(make_commit("OP-2", &op2_sk, &s2, &r2)).unwrap() },
        // After commit_by (00:32:00Z), OP-1 tries to reveal tampered runs -> equivocation!
        LedgerEntry { time: "2026-06-01T00:35:00Z".into(), record: serde_json::to_value(make_run("OP-1", &op1_sk, &s1, r3.clone())).unwrap() },
    ];
    let out2 = ledger2.replay(&entries2, &KeyResolver::new());
    assert!(!out2[5].accepted && out2[5].reason.as_deref().unwrap().contains("equivocated"));
    assert!(!out2[7].accepted && out2[7].reason.as_deref().unwrap().contains("does not match prior commit_digest"));
    let st2 = ledger2.status("CASE-CR-01", parse_utc_timestamp("2026-06-01T01:15:00Z").unwrap()).unwrap();
    let kinds: Vec<&str> = st2.fault_proofs.iter().map(|f| f.fault_kind.as_str()).collect();
    assert!(kinds.contains(&"equivocation"), "expected equivocation fault proof: {kinds:?}");
    assert!(kinds.contains(&"non_reveal"), "expected non_reveal fault proof for OP-2: {kinds:?}");
    assert!(kinds.contains(&"liveness_omission"), "expected liveness_omission fault proof for OP-3: {kinds:?}");
    assert!(st2.fault_proofs.iter().all(|f| f.slash_eligible && f.honest_minority_shielded));
}

#[test]
fn unison_t5_antidrift_rp_interp_floor_and_antirift_schism() {
    let issuer_sk = sk("rp-issuer");
    let reg_sk = sk("rp-regulator");
    let base_floor = GateThresholds {
        tier_a_min_margin_q8: 160,
        tier_b_min_margin_q8: 96,
        min_confidence_q8: 180,
    };
    let layer_env = build_signed_layer(
        "rp:utopia-gov",
        "utopia-gate-v1",
        "sha256:utopia-judge-q4",
        base_floor,
        &issuer_sk,
    )
    .unwrap();
    let layer_val = env_to_serde(&layer_env).unwrap();
    let head_id = rp::record_id(&layer_env);

    // Valid tightening diff (never weakens floor)
    let tight = GateThresholds {
        tier_a_min_margin_q8: 192,
        tier_b_min_margin_q8: 120,
        min_confidence_q8: 200,
    };
    let diff_ok_env = build_signed_diff(
        "rp:utopia-gov",
        "utopia-gate-v1",
        1,
        &head_id,
        tight,
        parse_utc_timestamp("2026-06-10T00:00:00Z").unwrap(),
        "sha256:tighten-for-audit",
        &reg_sk,
    )
    .unwrap();
    let diff_ok = env_to_serde(&diff_ok_env).unwrap();

    // Weakening diff (attempts to relax tier_a below base_floor=160) -> MUST be rejected by rp::interp!
    let weak = GateThresholds {
        tier_a_min_margin_q8: 120,
        tier_b_min_margin_q8: 96,
        min_confidence_q8: 180,
    };
    let diff_weak_env = build_signed_diff(
        "rp:utopia-gov",
        "utopia-gate-v1",
        1,
        &head_id,
        weak,
        parse_utc_timestamp("2026-06-10T00:00:00Z").unwrap(),
        "sha256:weak-attempt",
        &reg_sk,
    )
    .unwrap();
    let diff_weak = env_to_serde(&diff_weak_env).unwrap();

    let thresholds = RiftThresholds {
        max_open_fork_persistence_bp: 1500,
        max_open_fork_age_seconds: 86_400,
        max_panel_dispersion_bp: 2000,
        max_authority_deviation_bp: 1500,
        max_portal_schism_bp: 500,
        max_ghost_rate_bp: 500,
        max_golden_flip_rate_bp: 500,
    };

    // Case 1: Floor weakened -> drift_blocked = true, block_promotion!
    let req_weak = RiftEvalRequest {
        jurisdiction_id: "utopia".into(),
        rule_id: "utopia-tax-2026".into(),
        epoch_start: "2026-06-01T00:00:00Z".into(),
        epoch_end: "2026-06-02T00:00:00Z".into(),
        emitted_at: "2026-06-02T00:00:00Z".into(),
        samples: vec![],
        golden_cases: vec![GoldenCase {
            case_id: "G1".into(),
            baseline_outcome: "pay_full".into(),
            candidate_outcome: "pay_full".into(),
            floor_protected: true,
        }],
        thresholds: thresholds.clone(),
        interp_network: Some("rp:utopia-gov".into()),
        interp_layer: Some(layer_val.clone()),
        interp_diffs: vec![diff_weak],
        interp_issuer_keys: vec![pubkey_hex(&issuer_sk.public())],
        interp_regulator_keys: vec![pubkey_hex(&reg_sk.public())],
    };
    let (alert_w, _, floor_w) = evaluate_antidrift_and_rift(&req_weak).unwrap();
    assert!(!alert_w.floor_preserved);
    assert!(alert_w.drift_blocked);
    assert_eq!(alert_w.recommended_action, "block_promotion");
    assert_eq!(floor_w.unwrap().effective, [160, 96, 180]); // failed closed to base_floor!

    // Case 2: Valid tightening diff + high open-fork & authority deviation -> rulediff_amendment!
    let req_rift = RiftEvalRequest {
        jurisdiction_id: "utopia".into(),
        rule_id: "utopia-tax-2026".into(),
        epoch_start: "2026-06-01T00:00:00Z".into(),
        epoch_end: "2026-06-02T00:00:00Z".into(),
        emitted_at: "2026-06-02T00:00:00Z".into(),
        samples: vec![
            RiftTelemetrySample {
                case_id: "C1".into(),
                ghost_l0: false,
                open_fork: true,
                open_fork_age_seconds: 172_800,
                panel_dispersed: true,
                authority_deviated: true,
                portal_conflict: false,
            },
            RiftTelemetrySample {
                case_id: "C2".into(),
                ghost_l0: false,
                open_fork: true,
                open_fork_age_seconds: 90_000,
                panel_dispersed: false,
                authority_deviated: false,
                portal_conflict: false,
            },
        ],
        golden_cases: vec![GoldenCase {
            case_id: "G1".into(),
            baseline_outcome: "pay_full".into(),
            candidate_outcome: "pay_full".into(),
            floor_protected: true,
        }],
        thresholds,
        interp_network: Some("rp:utopia-gov".into()),
        interp_layer: Some(layer_val),
        interp_diffs: vec![diff_ok],
        interp_issuer_keys: vec![pubkey_hex(&issuer_sk.public())],
        interp_regulator_keys: vec![pubkey_hex(&reg_sk.public())],
    };
    let (alert_r, golden_r, floor_r) = evaluate_antidrift_and_rift(&req_rift).unwrap();
    assert!(alert_r.floor_preserved);
    assert!(!alert_r.drift_blocked);
    assert!(golden_r.passed);
    assert_eq!(floor_r.unwrap().effective, [192, 120, 200]);
    assert_eq!(alert_r.indicators.open_fork_persistence_bp, 10_000);
    assert_eq!(alert_r.recommended_action, "rulediff_amendment");

    // Wasm ABI parity!
    let wasm_json = handle_evaluate_antidrift_rift(serde_json::to_string(&req_rift).unwrap().as_bytes()).unwrap();
    let parsed: Value = serde_json::from_str(&wasm_json).unwrap();
    assert_eq!(parsed["alert"]["recommended_action"], "rulediff_amendment");
    assert_eq!(parsed["interp_floor"]["effective"], json!([192, 120, 200]));
}

#[test]
fn unison_t6_postnorm_law_vectors_counterfactual_sim_and_generate_fixtures() {
    // 1. Multi-epoch post-normative law vector aggregation + sunset/review triggers.
    let mut snapshots = Vec::new();
    for (ep, start, end, open_ratio_n, dev_n) in [
        ("2026-Q1", "2026-01-01T00:00:00Z", "2026-03-31T23:59:59Z", 6, 4),
        ("2026-Q2", "2026-04-01T00:00:00Z", "2026-06-30T23:59:59Z", 8, 5),
        ("2026-Q3", "2026-07-01T00:00:00Z", "2026-09-30T23:59:59Z", 9, 6),
    ] {
        for i in 0..10 {
            snapshots.push(CaseOutcomeSnapshot {
                jurisdiction_id: "utopia".into(),
                rule_id: "utopia-municipal-grant-2026".into(),
                provision_address: "utopia.code.sec4.p2".into(),
                fork_id: Some("utopia-fork-01".into()),
                epoch_id: ep.into(),
                epoch_start: start.into(),
                epoch_end: end.into(),
                ghost_l0: false,
                open_fork: i < open_ratio_n,
                panel_dispersed: i < open_ratio_n,
                challenged: i < dev_n,
                challenge_upheld: i < (dev_n / 2),
                court_deviated: i < dev_n,
                appeal_reversed: i == 0,
                portal_conflict: false,
                silence_fired: false,
                resolution_seconds: 1800 + (i as u64) * 300,
            });
        }
    }
    let policy = PostNormPolicy {
        schema: "osg.postnorm-policy/1".into(),
        policy_id: "utopia-postnorm-v1".into(),
        jurisdiction_id: "utopia".into(),
        rule_id: "utopia-municipal-grant-2026".into(),
        min_sample_size: 10,
        consecutive_epochs: 2,
        max_ghost_l0_bp: 500,
        max_open_fork_bp: 2000,
        max_panel_dispersion_bp: 2000,
        max_court_deviation_bp: 1500,
        max_appeal_reversal_bp: 1500,
        max_friction_bp: 2500,
        sunset_grace_seconds: 2_592_000,
        require_counterfactual_sim: true,
        floor_interp_layer_id: Some("utopia-gate-v1".into()),
    };
    let vectors = aggregate_law_vectors(&snapshots).unwrap();
    assert_eq!(vectors.len(), 3);
    assert!(vectors[0].drift_l1_bp.is_none());
    assert!(vectors[1].drift_l1_bp.unwrap() > 0);
    let rep = evaluate_postnorm_policy(&policy, &vectors).unwrap();
    assert_eq!(rep.triggers.len(), 1);
    assert_eq!(rep.triggers[0].trigger_kind, "sunset_draft"); // 3 consecutive epochs > 2 + high friction!

    // 2. Counterfactual RuleDiff + Module 01 amendment simulator (closing U01_bond_multiplier earlier!).
    let (_, base_bundle) = load_utopia_bundle_files();
    let mut prop_bundle = base_bundle.clone();
    // Proposed amendment accelerates council_utopia scope="everyone" closure on U01_bond_multiplier to 2026-01-01!
    let mut fixed_forks = Vec::new();
    for line in base_bundle.forks_jsonl.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let mut fv: Value = serde_json::from_str(line).unwrap();
        if fv.get("id").and_then(Value::as_str) == Some("U01_bond_multiplier") {
            fv["closure"] = json!({
                "operation": "resolve",
                "act": "act_beta_2026:art.1",
                "author": "council_utopia",
                "scope": "everyone",
                "valid_from": "2026-01-01",
                "source": "https://example.invalid/act-beta-accelerated",
                "target_branch": "full_rate"
            });
        }
        fixed_forks.push(serde_json::to_string(&fv).unwrap());
    }
    prop_bundle.forks_jsonl = fixed_forks.join("\n") + "\n";

    // Build real signed `rp.genesis/1` + `rp.interp-layer/1` replayed through real `rp::ledger::Ledger`!
    let rp_sk = sk("utopia-rp-council");
    let rp_pk_hex = pubkey_hex(&rp_sk.public());
    let rp_gen_env = rp::sign_set(
        &env_obj([
            ("schema", EnvValue::from("rp.genesis/1")),
            ("network", EnvValue::from("rp:utopia-council")),
            ("created_at", EnvValue::from("2026-01-01T00:00:00Z")),
            ("profile", EnvValue::from("en-core-v1")),
            (
                "issuers",
                EnvValue::Arr(vec![env_obj([
                    ("id", EnvValue::from("UTOPIA-COUNCIL")),
                    ("name", EnvValue::from("Utopia Council")),
                    ("rank", EnvValue::from("1")),
                    ("instruments", EnvValue::Arr(vec![EnvValue::from("RULE")])),
                    ("keys", EnvValue::Arr(vec![EnvValue::from(rp_pk_hex.as_str())])),
                    ("threshold", EnvValue::from("1")),
                ])]),
            ),
            ("census_sources", EnvValue::Arr(vec![])),
        ]),
        &[&rp_sk],
    );
    let rp_layer_env = build_signed_layer(
        "rp:utopia-council",
        "utopia-gate-v1",
        "sha256:utopia-judge-q4",
        GateThresholds {
            tier_a_min_margin_q8: 160,
            tier_b_min_margin_q8: 96,
            min_confidence_q8: 180,
        },
        &rp_sk,
    )
    .unwrap();

    let cf_req = CounterfactualRequest {
        baseline_bundle: base_bundle,
        proposed_bundle: prop_bundle,
        historical_cases: vec![
            HistoricalCaseInput {
                case_id: "HIST-01-STD".into(),
                as_of_date: "2026-03-15".into(),
                facts: json!({
                    "entity_class": "standard"
                }),
                outcome_field: "required_bond_crd".into(),
            },
            HistoricalCaseInput {
                case_id: "HIST-02-EXEMPT".into(),
                as_of_date: "2026-03-15".into(),
                facts: json!({
                    "entity_class": "exempt"
                }),
                outcome_field: "required_bond_crd".into(),
            },
        ],
        rp_network: Some("rp:utopia-council".into()),
        rp_ledger_entries: vec![
            osg_governance::postnorm::RpLedgerEntry {
                time: "2026-01-01T00:00:00Z".into(),
                record: env_to_serde(&rp_gen_env).unwrap(),
            },
            osg_governance::postnorm::RpLedgerEntry {
                time: "2026-01-02T00:00:00Z".into(),
                record: env_to_serde(&rp_layer_env).unwrap(),
            },
        ],
    };
    let delta = simulate_amendment_counterfactual(&cf_req).unwrap();
    assert_eq!(delta.cases_replayed, 2);
    assert_eq!(delta.baseline_ghost_bp, 5000);
    assert_eq!(delta.proposed_ghost_bp, 0);
    assert_eq!(delta.ghost_delta_bp, -5000);
    assert_eq!(delta.baseline_open_fork_bp, 10000);
    assert_eq!(delta.proposed_open_fork_bp, 0);
    assert_eq!(delta.open_fork_delta_bp, -10000);
    assert_eq!(delta.flipped_cases, 2);
    assert!(delta.rp_checked && delta.rp_all_accepted, "rp findings: {:?}", delta.rp_findings);

    // Wasm ABI parity for BOTH evaluate_postnorm_abi AND simulate_amendment_abi!
    let pn_req = json!({ "policy": policy, "snapshots": snapshots });
    let pn_wasm = handle_evaluate_postnorm(pn_req.to_string().as_bytes()).unwrap();
    let pn_parsed: Value = serde_json::from_str(&pn_wasm).unwrap();
    assert_eq!(pn_parsed["triggers"][0]["trigger_kind"], "sunset_draft");

    let cf_wasm = handle_simulate_amendment(serde_json::to_string(&cf_req).unwrap().as_bytes()).unwrap();
    let cf_parsed: Value = serde_json::from_str(&cf_wasm).unwrap();
    assert_eq!(cf_parsed["rp_all_accepted"], true);

    // Emit unison_pack.json & unison_schema_samples.json when OSG_WRITE_FIXTURES=1!
    if std::env::var("OSG_WRITE_FIXTURES").as_deref() == Ok("1") {
        let (manifest, proof, mpol, _) = build_verified_model_and_proof();
        let fault = osg_decisions::build_fault_proof(
            "equivocation",
            "OP-1",
            Some("CASE-CR-01".into()),
            Some(1),
            vec![
                format!("sha256:{}", sha256_hex(b"commit-a")),
                format!("sha256:{}", sha256_hex(b"commit-b")),
            ],
            true,
            Some(osg_decisions::RewardClaim {
                beneficiary: "challenger_pool".into(),
                share_bp: 5000,
                bond_sink_ref: "rito:bond_sink".into(),
            }),
            parse_utc_timestamp("2026-06-01T00:06:00Z").unwrap(),
        )
        .unwrap();
        let commit_sample = PanelCommitRecord {
            schema: "osg.panel-commit/1".into(),
            case_id: "CASE-CR-01".into(),
            level: 1,
            operator_id: "OP-1".into(),
            commit_digest: format!("sha256:{}", sha256_hex(b"sealed-commit")),
            sig: SignatureObj::sign(
                &sk("cr-op1"),
                "osg",
                DOMAIN_SIG,
                &format!("sha256:{}", sha256_hex(b"sealed-commit")),
            ),
        };
        let issuer_sk = sk("rp-issuer");
        let reg_sk = sk("rp-regulator");
        let layer_env = build_signed_layer(
            "rp:utopia-gov",
            "utopia-gate-v1",
            "sha256:utopia-judge-q4",
            GateThresholds { tier_a_min_margin_q8: 160, tier_b_min_margin_q8: 96, min_confidence_q8: 180 },
            &issuer_sk,
        )
        .unwrap();
        let head_id = rp::record_id(&layer_env);
        let diff_ok_env = build_signed_diff(
            "rp:utopia-gov",
            "utopia-gate-v1",
            1,
            &head_id,
            GateThresholds { tier_a_min_margin_q8: 192, tier_b_min_margin_q8: 120, min_confidence_q8: 200 },
            parse_utc_timestamp("2026-06-10T00:00:00Z").unwrap(),
            "sha256:tighten-for-audit",
            &reg_sk,
        )
        .unwrap();
        let rift_req = RiftEvalRequest {
            jurisdiction_id: "utopia".into(),
            rule_id: "utopia-municipal-grant-2026".into(),
            epoch_start: "2026-06-01T00:00:00Z".into(),
            epoch_end: "2026-06-02T00:00:00Z".into(),
            emitted_at: "2026-06-02T00:00:00Z".into(),
            samples: vec![
                RiftTelemetrySample {
                    case_id: "UT-2026-001".into(),
                    ghost_l0: false,
                    open_fork: true,
                    open_fork_age_seconds: 172_800,
                    panel_dispersed: true,
                    authority_deviated: true,
                    portal_conflict: false,
                },
                RiftTelemetrySample {
                    case_id: "UT-2026-002".into(),
                    ghost_l0: false,
                    open_fork: false,
                    open_fork_age_seconds: 0,
                    panel_dispersed: false,
                    authority_deviated: false,
                    portal_conflict: false,
                },
            ],
            golden_cases: vec![
                GoldenCase {
                    case_id: "GOLD-01".into(),
                    baseline_outcome: "grant_approved".into(),
                    candidate_outcome: "grant_approved".into(),
                    floor_protected: true,
                },
                GoldenCase {
                    case_id: "GOLD-02".into(),
                    baseline_outcome: "grant_reduced".into(),
                    candidate_outcome: "grant_reduced".into(),
                    floor_protected: true,
                },
            ],
            thresholds: RiftThresholds {
                max_open_fork_persistence_bp: 1500,
                max_open_fork_age_seconds: 86_400,
                max_panel_dispersion_bp: 2000,
                max_authority_deviation_bp: 1500,
                max_portal_schism_bp: 500,
                max_ghost_rate_bp: 500,
                max_golden_flip_rate_bp: 500,
            },
            interp_network: Some("rp:utopia-gov".into()),
            interp_layer: Some(env_to_serde(&layer_env).unwrap()),
            interp_diffs: vec![env_to_serde(&diff_ok_env).unwrap()],
            interp_issuer_keys: vec![pubkey_hex(&issuer_sk.public())],
            interp_regulator_keys: vec![pubkey_hex(&reg_sk.public())],
        };
        let (rift_alert, _, _) = evaluate_antidrift_and_rift(&rift_req).unwrap();

        let out_dir = repo_root().join("modules/decisions/tests/fixtures/utopia_decisions");
        fs::create_dir_all(&out_dir).unwrap();
        let unison_samples = json!({
            "model_manifest": manifest,
            "inference_proof": proof,
            "panel_commit": commit_sample,
            "fault_proof": fault,
            "rift_alert": rift_alert,
            "law_vector": vectors[1],
            "postnorm_policy": policy,
        });
        fs::write(
            out_dir.join("unison_schema_samples.json"),
            serde_json::to_string_pretty(&unison_samples).unwrap() + "\n",
        )
        .unwrap();

        let unison_pack = json!({
            "model_proof_request": {
                "manifest": unison_samples["model_manifest"],
                "proof": unison_samples["inference_proof"],
                "policy": mpol,
                "keys_hex": [
                    pubkey_hex(&sk("utopia-model-publisher").public()),
                    pubkey_hex(&sk("utopia-model-operator").public()),
                    pubkey_hex(&sk("utopia-model-cosigner").public()),
                ],
            },
            "rift_request": rift_req,
            "postnorm_request": pn_req,
            "counterfactual_request": cf_req,
        });
        fs::write(
            out_dir.join("unison_workbench_pack.json"),
            serde_json::to_string_pretty(&unison_pack).unwrap() + "\n",
        )
        .unwrap();
    }
    let _ = (
        handle_verify_notarization,
        handle_verify_portal_facts,
        handle_evaluate_auto_judgment,
        handle_replay_decision_ledger,
        evaluate_auto_judgment,
        AutoJudgmentRequest {
            charter: &Charter {
                schema: String::new(),
                charter_id: String::new(),
                jurisdiction_id: String::new(),
                rule_id: String::new(),
                bundle_sha256: String::new(),
                engine_wasm_sha256: String::new(),
                required_portals: BTreeMap::new(),
                assurance_policy_digest: String::new(),
                outcomes: OutcomeSpace::Numeric { numeric_unit: String::new() },
                auto_judgment: AutoJudgmentConfig {
                    enabled: false,
                    execution_class: String::new(),
                    min_support_level: 0,
                    block_on_contested: false,
                    block_on_court_flag: vec![],
                    dispute_window_seconds: 0,
                    escalation_level: 1,
                },
                levels: vec![],
                separation_policy: None,
            },
            bundle: &load_utopia_bundle_files().0,
            engine_wasm_sha256: "",
            portals: &[],
            policies_by_digest: &BTreeMap::new(),
            facts: &[],
            revocations: &[],
            extra_keys: &KeyResolver::new(),
            subject_id: "",
            as_of_date: "",
            evaluated_at: "",
            outcome_field: "",
        },
        CourtOrderRecord {
            schema: String::new(),
            order_id: String::new(),
            case_id: String::new(),
            level: 1,
            authority_id: String::new(),
            order_kind: String::new(),
            fork_id: None,
            court_flag: None,
            closure: None,
            sig_set: vec![],
            notarization: Notarization {
                schema: String::new(),
                subject_id: String::new(),
                subject_kind: String::new(),
                notarized_at: String::new(),
                signers: vec![],
                stack: None,
                anchors: vec![],
                attestations: vec![],
                cosignatures: vec![],
                chain_anchors: vec![],
            },
        },
        DecisionRecord {
            schema: String::new(),
            case_id: String::new(),
            level: 1,
            outcome: String::new(),
            reasons: String::new(),
            cited_provisions: vec![],
            deviation: Some(DeviationSpec { reasons: String::new() }),
            sig_set: vec![],
            notarization: None,
        },
        PortalFact {
            schema: String::new(),
            fact_id: String::new(),
            portal_id: String::new(),
            publisher_id: String::new(),
            subject_id: String::new(),
            field: String::new(),
            value: Value::Null,
            observed_at: String::new(),
            valid_from: String::new(),
            valid_until: None,
            supersedes: None,
            sig_set: vec![],
            notarization: Notarization {
                schema: String::new(),
                subject_id: String::new(),
                subject_kind: String::new(),
                notarized_at: String::new(),
                signers: vec![],
                stack: None,
                anchors: vec![],
                attestations: vec![],
                cosignatures: vec![],
                chain_anchors: vec![],
            },
        },
    );
}

// SPDX-License-Identifier: Apache-2.0
//! End-to-end deterministic Utopia test suite across OSG Modules 01, 02, 03, and 04.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use ciborium::value::{Integer, Value as Cbor};
use envelope_jev::asic::{encode_cert_chain_der, ATTESTATION_TYPE as TYPE_HARDWIRED_ASIC};
const TYPE_AWS_NITRO: &str = "aws-nitro/1";
use osg_assurance::env_tlog::{
    inclusion_proof, leaf_hash, tree_hash, VKey, ALG_COSIGNATURE_V1, ALG_ED25519,
};
use osg_assurance::build_signed_checkpoint;
use osg_assurance::{
    b64_encode, domain_digest, hex_encode, pubkey_hex, parse_strict_json, parse_utc_timestamp, sha256_bytes,
    sha256_hex, sig_message, verify_notarization, AnchorEntry, AssurancePolicy, AttestationEntry,
    AttestationPolicy, CosignatureEntry, CosignerPolicy, InputRef, KeyResolver, LogPolicy,
    Notarization, PropertyState, StackPin, SecretKey, SignatureObj, DOMAIN_COSIGNATURE,
    DOMAIN_ENCLAVE, DOMAIN_SIG, MANDATORY_LIMITATIONS,
};
use osg_decisions::{
    evaluate_auto_judgment, AppealRecord, AuthoritySpec, AutoJudgmentAttachment, AutoJudgmentConfig,
    AutoJudgmentRequest, BeaconRoundRecord, BeaconSpec, BundleDocument, BundleFiles,
    BundleVersionEntry, CaseRecord, ChallengeRecord, Charter, CharterLevel, CourtOrderRecord,
    DecisionLedger, DecisionRecord, DeviationSpec, GenesisRecord, JudgmentPanelConfig, LedgerEntry,
    ModelRunItem, OperatorSpec, OutcomeSpace, PanelRunRecord, PartyRecord, PinnedModel,
    SilenceRule, DECISIONS_LIMITATIONS,
};
use osg_decisions_wasm::{handle_evaluate_auto_judgment, handle_replay_decision_ledger};
use osg_portals::{
    verify_portal_facts, FactRevocation, Portal, PortalError, PortalFact, PortalVerifyRequest,
    PublisherSpec,
};
use p384::ecdsa::signature::Signer as P384Signer;
use p384::ecdsa::SigningKey as P384SigningKey;
use serde_json::{json, Value};

// --- Minimal deterministic X.509 v3 DER helpers for tests (Ed25519 & P-384) ---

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
    // KeyUsage BIT STRING: bit 0 = digitalSignature (0x80), bit 5 = keyCertSign (0x04).
    let bits = if is_ca {
        vec![0x03, 0x02, 0x02, 0x04] // unused=2, bit 5
    } else {
        vec![0x03, 0x02, 0x07, 0x80] // unused=7, bit 0
    };
    der_ext(&[2, 5, 29, 15], true, &bits)
}

fn der_basic_constraints_ext(is_ca: bool) -> Vec<u8> {
    let bc = if is_ca {
        der_seq(&[der_tlv(0x01, &[0xff])])
    } else {
        der_seq(&[])
    };
    der_ext(&[2, 5, 29, 19], true, &bc)
}

fn build_ed25519_cert(
    serial: u8,
    issuer_cn: &str,
    subject_cn: &str,
    subject_pk: &[u8; 32],
    issuer_sk: &SecretKey,
    is_ca: bool,
    extra_exts: Vec<Vec<u8>>,
) -> Vec<u8> {
    let alg = der_seq(&[der_oid(&[1, 3, 101, 112])]);
    let spki = der_seq(&[alg.clone(), der_bit_string(subject_pk)]);
    let mut exts = vec![der_basic_constraints_ext(is_ca), der_key_usage_ext(is_ca)];
    exts.extend(extra_exts);
    let exts_wrapped = der_tlv(0xa3, &der_seq(&exts));

    let tbs = der_seq(&[
        der_tlv(0xa0, &der_tlv(0x02, &[0x02])), // v3
        der_tlv(0x02, &[serial]),
        alg.clone(),
        der_name_cn(issuer_cn),
        der_validity("250101000000Z", "300101000000Z"),
        der_name_cn(subject_cn),
        spki,
        exts_wrapped,
    ]);
    let sig = issuer_sk.sign_raw(&tbs);
    der_seq(&[tbs, alg, der_bit_string(&sig)])
}

fn build_p384_cert(
    serial: u8,
    issuer_cn: &str,
    subject_cn: &str,
    subject_vk: &p384::ecdsa::VerifyingKey,
    issuer_sk: &P384SigningKey,
    is_ca: bool,
) -> Vec<u8> {
    let sig_alg = der_seq(&[der_oid(&[1, 2, 840, 10045, 4, 3, 3])]); // ecdsa-with-SHA384
    let spki_alg = der_seq(&[
        der_oid(&[1, 2, 840, 10045, 2, 1]), // id-ecPublicKey
        der_oid(&[1, 3, 132, 0, 34]),       // secp384r1
    ]);
    let sec1 = subject_vk.to_encoded_point(false);
    let spki = der_seq(&[spki_alg, der_bit_string(sec1.as_bytes())]);
    let exts = vec![der_basic_constraints_ext(is_ca), der_key_usage_ext(is_ca)];
    let exts_wrapped = der_tlv(0xa3, &der_seq(&exts));

    let tbs = der_seq(&[
        der_tlv(0xa0, &der_tlv(0x02, &[0x02])),
        der_tlv(0x02, &[serial]),
        sig_alg.clone(),
        der_name_cn(issuer_cn),
        der_validity("250101000000Z", "300101000000Z"),
        der_name_cn(subject_cn),
        spki,
        exts_wrapped,
    ]);
    let sig: p384::ecdsa::DerSignature = issuer_sk.sign(&tbs);
    der_seq(&[tbs, sig_alg, der_bit_string(sig.as_bytes())])
}

fn build_nitro_cose_evidence(
    root_der: &[u8],
    leaf_der: &[u8],
    leaf_sk: &P384SigningKey,
    timestamp_ms: u64,
    pcrs: [[u8; 48]; 3],
    user_data: Option<Vec<u8>>,
    public_key: Option<Vec<u8>>,
) -> String {
    let [pcr0, pcr1, pcr2] = pcrs;
    let mut doc_entries = vec![
        (Cbor::Text("module_id".into()), Cbor::Text("utopia-enclave-01".into())),
        (Cbor::Text("digest".into()), Cbor::Text("SHA384".into())),
        (Cbor::Text("timestamp".into()), Cbor::Integer(Integer::from(timestamp_ms))),
        (
            Cbor::Text("pcrs".into()),
            Cbor::Map(vec![
                (Cbor::Integer(Integer::from(0)), Cbor::Bytes(pcr0.to_vec())),
                (Cbor::Integer(Integer::from(1)), Cbor::Bytes(pcr1.to_vec())),
                (Cbor::Integer(Integer::from(2)), Cbor::Bytes(pcr2.to_vec())),
            ]),
        ),
        (Cbor::Text("certificate".into()), Cbor::Bytes(leaf_der.to_vec())),
        (Cbor::Text("cabundle".into()), Cbor::Array(vec![Cbor::Bytes(root_der.to_vec())])),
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
        &Cbor::Map(vec![(Cbor::Integer(Integer::from(1)), Cbor::Integer(Integer::from(-35)))]),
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

// --- Shared Utopia Fixture World ---

fn sk(label: &str) -> SecretKey {
    SecretKey::from_seed(&sha256_bytes(label.as_bytes()))
}

fn load_utopia_bundle() -> BundleDocument {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("engine")
        .join("tests")
        .join("fixtures")
        .join("utopia");
    let read_lf = |p: PathBuf| fs::read_to_string(p).unwrap().replace("\r\n", "\n");
    let files = BundleFiles {
        jurisdiction_json: read_lf(root.join("jurisdiction.json")),
        rule_json: read_lf(root.join("rule.json")),
        constants_jsonl: read_lf(root.join("constants.jsonl")),
        forks_jsonl: read_lf(root.join("forks.jsonl")),
        evidence_jsonl: read_lf(root.join("evidence.jsonl")),
        provisions_jsonl: read_lf(root.join("provisions.jsonl")),
        versions: vec![
            BundleVersionEntry {
                name: "act_beta_2026.json".into(),
                content: read_lf(root.join("versions").join("act_beta_2026.json")),
            },
            BundleVersionEntry {
                name: "act_gamma_2027.json".into(),
                content: read_lf(root.join("versions").join("act_gamma_2027.json")),
            },
        ],
    };
    let mut doc = BundleDocument {
        bundle_format_version: "0.1".into(),
        sha256: String::new(),
        files,
    };
    doc.sha256 = doc.compute_sha256();
    doc
}

struct UtopiaWorld {
    bundle: BundleDocument,
    engine_wasm_sha256: String,
    log_sk: SecretKey,
    wit1_sk: SecretKey,
    wit2_sk: SecretKey,
    cosig_sk: SecretKey,
    asic_ca_der: Vec<u8>,
    asic_leaf_der: Vec<u8>,
    asic_dev_sk: SecretKey,
    asic_measurement: String,
    portal_pub_sk: SecretKey,
    policy: AssurancePolicy,
    policy_digest: String,
    portal: Portal,
    charter: Charter,
    extra_keys: KeyResolver,
    reg_sk: SecretKey,
    agency_sk: SecretKey,
    court_sk: SecretKey,
    op1_sk: SecretKey,
    op2_sk: SecretKey,
    op3_sk: SecretKey,
    beacon_sk: SecretKey,
    party_sk: SecretKey,
    model_digest: String,
}

impl UtopiaWorld {
    fn new() -> Self {
        let bundle = load_utopia_bundle();
        let engine_wasm_sha256 =
            "5eccc412863eb6c5875e96212e953d7ec19915a0afc7d63cb465b4739cd7d20a".to_string();
        let model_digest = format!("sha256:{}", sha256_hex(b"utopia-bond-verifier-model-v1"));

        let log_sk = sk("utopia/tlog");
        let wit1_sk = sk("utopia/witness-1");
        let wit2_sk = sk("utopia/witness-2");
        let cosig_sk = sk("utopia/cosigner-1");

        let asic_ca_sk = sk("utopia/asic-foundry-ca");
        let asic_dev_sk = sk("utopia/asic-device-01");
        let mask_bytes = sha256_bytes(b"utopia-silicon-photomask-v1");
        let asic_measurement = format!("asic:sha256:{}", hex_encode(&mask_bytes));

        let asic_ca_der = build_ed25519_cert(
            1,
            "Utopia Silicon Foundry Root CA",
            "Utopia Silicon Foundry Root CA",
            asic_ca_sk.public().raw(),
            &asic_ca_sk,
            true,
            vec![],
        );
        let asic_leaf_der = build_ed25519_cert(
            2,
            "Utopia Silicon Foundry Root CA",
            "Utopia Device 01",
            asic_dev_sk.public().raw(),
            &asic_ca_sk,
            false,
            vec![
                der_ext(&[1, 3, 6, 1, 3, 20261, 1], false, &mask_bytes),
                der_ext(&[1, 3, 6, 1, 3, 20261, 2], false, b"UTOPIA-SN-0001"),
                der_ext(&[1, 3, 6, 1, 3, 20261, 3], false, &[0x07]),
            ],
        );

        let log_policy = LogPolicy {
            log_type: "envelope-log".into(),
            id: "log.utopia.invalid/osg".into(),
            log_key: VKey::new("log.utopia.invalid/osg", ALG_ED25519, log_sk.public()).encode(),
            witnesses: vec![
                VKey::new("wit1.utopia.invalid", ALG_COSIGNATURE_V1, wit1_sk.public()).encode(),
                VKey::new("wit2.utopia.invalid", ALG_COSIGNATURE_V1, wit2_sk.public()).encode(),
            ],
            witness_threshold: 2,
        };

        let policy = AssurancePolicy {
            schema: "osg.assurance-policy/1".into(),
            policy_id: "utopia-full-stack-v1".into(),
            min_level: Some(2),
            require: vec![
                "signed".into(),
                "anchored".into(),
                "attested".into(),
                "cosigned".into(),
            ],
            logs: vec![log_policy],
            log_threshold: 1,
            attestations: vec![AttestationPolicy {
                att_type: TYPE_HARDWIRED_ASIC.into(),
                measurements: vec![asic_measurement.clone()],
                max_age_seconds: 86_400,
                trusted_roots_b64: vec![b64_encode(&asic_ca_der)],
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
        let policy_digest = policy.digest().unwrap();

        let portal_pub_sk = sk("utopia/registry-publisher");
        let portal = Portal {
            schema: "osg.portal/1".into(),
            portal_id: "utopia.registry".into(),
            jurisdiction_id: "utopia".into(),
            stream_kind: "registry".into(),
            publishers: vec![PublisherSpec {
                id: "UTOPIA-REG".into(),
                keys: vec![pubkey_hex(&portal_pub_sk.public())],
                threshold: 1,
            }],
            fact_keys: vec![
                "entity_class".into(),
                "license_tags".into(),
                "risk_band".into(),
            ],
            max_staleness_seconds: 7_200,
            policy_digest: policy_digest.clone(),
        };

        let mut required_portals = BTreeMap::new();
        required_portals.insert("entity_class".into(), "utopia.registry".into());
        required_portals.insert("license_tags".into(), "utopia.registry".into());
        required_portals.insert("risk_band".into(), "utopia.registry".into());

        let charter = Charter {
            schema: "osg.charter/1".into(),
            charter_id: "UTOPIA-BOND-V1".into(),
            jurisdiction_id: "utopia".into(),
            rule_id: "utopia_licensing_bond".into(),
            bundle_sha256: bundle.sha256.clone(),
            engine_wasm_sha256: engine_wasm_sha256.clone(),
            required_portals,
            assurance_policy_digest: policy_digest.clone(),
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
            levels: vec![
                CharterLevel {
                    level: 1,
                    authority_id: "UTOPIA-AGENCY".into(),
                    role: "agency".into(),
                    decide_within_seconds: 86_400 * 5,
                    on_silence: SilenceRule::Keyword("escalate".into()),
                    appeal_within_seconds: Some(86_400 * 3),
                    can_emit_court_flag: false,
                    can_close_fork: false,
                    judgment_panel: Some(JudgmentPanelConfig {
                        models: vec![PinnedModel { id: "osg-bond-v1".into(), digest: model_digest.clone(), model_family: None }],
                        panel_size: 2,
                        quorum: 2,
                        commit_reveal_required: false,
                        commit_within_seconds: None,
                        max_share_per_model_family_bp: None,
                        min_model_families: None,
                        run_within_seconds: 86_400,
                        aggregation: "median".into(),
                        tolerance_bp: Some(500),
                        require_run_attestation: true,
                    }),
                },
                CharterLevel {
                    level: 2,
                    authority_id: "SUPREME-COURT".into(),
                    role: "supreme_court".into(),
                    decide_within_seconds: 86_400 * 10,
                    on_silence: SilenceRule::Keyword("upheld".into()),
                    appeal_within_seconds: None,
                    can_emit_court_flag: true,
                    can_close_fork: true,
                    judgment_panel: None,
                },
            ],
            separation_policy: None,
        };

        let mut extra_keys = KeyResolver::default();
        extra_keys.insert(asic_dev_sk.public());
        extra_keys.insert(portal_pub_sk.public());

        Self {
            bundle,
            engine_wasm_sha256,
            log_sk,
            wit1_sk,
            wit2_sk,
            cosig_sk,
            asic_ca_der,
            asic_leaf_der,
            asic_dev_sk,
            asic_measurement,
            portal_pub_sk,
            policy,
            policy_digest,
            portal,
            charter,
            extra_keys,
            reg_sk: sk("utopia/registrar"),
            agency_sk: sk("utopia/agency"),
            court_sk: sk("utopia/supreme-court"),
            op1_sk: sk("utopia/op-1"),
            op2_sk: sk("utopia/op-2"),
            op3_sk: sk("utopia/op-3"),
            beacon_sk: sk("utopia/beacon"),
            party_sk: sk("utopia/party-acme"),
            model_digest,
        }
    }

    fn notarize(
        &self,
        subject_id: &str,
        subject_kind: &str,
        notarized_at: &str,
        anchor_ts: u64,
        stack: Option<StackPin>,
    ) -> Notarization {
        let leaf0 = leaf_hash(b"sha256:0000000000000000000000000000000000000000000000000000000000000000");
        let leaf1 = leaf_hash(subject_id.as_bytes());
        let leaves = vec![leaf0, leaf1];
        let root = tree_hash(&leaves);
        let proof = inclusion_proof(&leaves, 1)
            .into_iter()
            .map(|h| hex_encode(&h))
            .collect();
        let checkpoint = build_signed_checkpoint("log.utopia.invalid/osg", 2, &root, &self.log_sk,
            &[
                ("wit1.utopia.invalid", &self.wit1_sk, anchor_ts),
                ("wit2.utopia.invalid", &self.wit2_sk, anchor_ts + 5),
            ],
        );

        let chain_der = encode_cert_chain_der(&[&self.asic_ca_der, &self.asic_leaf_der]);
        let enclave_sig = self
            .asic_dev_sk
            .sign_raw(&sig_message("envelope", DOMAIN_ENCLAVE, subject_id));
        let cosig_raw = self
            .cosig_sk
            .sign_raw(&sig_message("envelope", DOMAIN_COSIGNATURE, subject_id));

        Notarization {
            schema: "osg.notarization/1".into(),
            subject_id: subject_id.to_string(),
            subject_kind: subject_kind.to_string(),
            notarized_at: notarized_at.to_string(),
            signers: vec![SignatureObj::sign(&self.asic_dev_sk, "osg", DOMAIN_SIG, subject_id)],
            stack,
            anchors: vec![AnchorEntry {
                log_type: "envelope-log".into(),
                log_id: "log.utopia.invalid/osg".into(),
                checkpoint,
                leaf_index: 1,
                tree_size: 2,
                inclusion_proof: proof,
            }],
            attestations: vec![AttestationEntry {
                schema: "envelope.attestation/1".into(),
                att_type: TYPE_HARDWIRED_ASIC.into(),
                subject: subject_id.to_string(),
                binding: "enclave-key".into(),
                evidence: b64_encode(&chain_der),
                enclave_sig: Some(b64_encode(&enclave_sig)),
            }],
            cosignatures: vec![CosignatureEntry {
                schema: "envelope.cosignature/1".into(),
                subject: subject_id.to_string(),
                key_id: self.cosig_sk.public().key_id(),
                value: b64_encode(&cosig_raw),
            }],
            chain_anchors: vec![],
        }
    }

    fn make_fact(
        &self,
        subject_id: &str,
        field: &str,
        value: Value,
        observed_at: &str,
        valid_from: &str,
        supersedes: Option<String>,
    ) -> PortalFact {
        let obs_ts = parse_utc_timestamp(observed_at).unwrap() as u64;
        let mut fact = PortalFact {
            schema: "osg.fact/1".into(),
            fact_id: String::new(),
            portal_id: "utopia.registry".into(),
            publisher_id: "UTOPIA-REG".into(),
            subject_id: subject_id.into(),
            field: field.into(),
            value,
            observed_at: observed_at.into(),
            valid_from: valid_from.into(),
            valid_until: None,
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
        fact.fact_id = fact.compute_id().unwrap();
        fact.sig_set = vec![SignatureObj::sign(&self.portal_pub_sk, "osg", DOMAIN_SIG, &fact.fact_id)];
        fact.notarization = self.notarize(&fact.fact_id, "fact", observed_at, obs_ts + 10, None);
        fact
    }

    fn standard_facts(&self, observed_at: &str) -> Vec<PortalFact> {
        vec![
            self.make_fact("ent:acme", "entity_class", json!("standard"), observed_at, "2024-01-01", None),
            self.make_fact("ent:acme", "license_tags", json!(["custody"]), observed_at, "2024-01-01", None),
            self.make_fact("ent:acme", "risk_band", json!("normal"), observed_at, "2024-01-01", None),
        ]
    }

    fn policies_map(&self) -> BTreeMap<String, AssurancePolicy> {
        let mut m = BTreeMap::new();
        m.insert(self.policy_digest.clone(), self.policy.clone());
        m
    }

    fn genesis_and_party_entries(&self) -> Vec<LedgerEntry> {
        let mut gen = GenesisRecord {
            schema: "osg.genesis/1".into(),
            network: "osg:utopia-v1".into(),
            created_at: "2025-01-01T00:00:00Z".into(),
            authorities: vec![
                AuthoritySpec {
                    id: "UTOPIA-AGENCY".into(),
                    keys: vec![pubkey_hex(&self.agency_sk.public())],
                    threshold: 1,
                },
                AuthoritySpec {
                    id: "SUPREME-COURT".into(),
                    keys: vec![pubkey_hex(&self.court_sk.public())],
                    threshold: 1,
                },
            ],
            registrars: vec![AuthoritySpec {
                id: "REG-1".into(),
                keys: vec![pubkey_hex(&self.reg_sk.public())],
                threshold: 1,
            }],
            operators: vec![
                OperatorSpec { id: "OP-1".into(), keys: vec![pubkey_hex(&self.op1_sk.public())] , group: None, vendor: None, site: None },
                OperatorSpec { id: "OP-2".into(), keys: vec![pubkey_hex(&self.op2_sk.public())] , group: None, vendor: None, site: None },
                OperatorSpec { id: "OP-3".into(), keys: vec![pubkey_hex(&self.op3_sk.public())] , group: None, vendor: None, site: None },
            ],
            beacon: BeaconSpec {
                scheme: "ed25519-chain".into(),
                public_key: pubkey_hex(&self.beacon_sk.public()),
            },
            portals: vec![self.portal.clone()],
            assurance_policies: vec![self.policy.clone()],
            charters: vec![self.charter.clone()],
            rekey_delay_seconds: 86_400,
            sig_set: vec![],
        };
        let mut gv = serde_json::to_value(&gen).unwrap();
        gv.as_object_mut().unwrap().remove("sig_set");
        let gid = domain_digest("osg", "genesis", &gv).unwrap();
        gen.sig_set = vec![
            SignatureObj::sign(&self.agency_sk, "osg", DOMAIN_SIG, &gid),
            SignatureObj::sign(&self.court_sk, "osg", DOMAIN_SIG, &gid),
            SignatureObj::sign(&self.reg_sk, "osg", DOMAIN_SIG, &gid),
            SignatureObj::sign(&self.op1_sk, "osg", DOMAIN_SIG, &gid),
            SignatureObj::sign(&self.op2_sk, "osg", DOMAIN_SIG, &gid),
            SignatureObj::sign(&self.op3_sk, "osg", DOMAIN_SIG, &gid),
        ];

        let mut party = PartyRecord {
            schema: "osg.party/1".into(),
            network: "osg:utopia-v1".into(),
            party_id: "acme".into(),
            key: pubkey_hex(&self.party_sk.public()),
            registrar: "REG-1".into(),
            sig_set: vec![],
        };
        let mut pv = serde_json::to_value(&party).unwrap();
        pv.as_object_mut().unwrap().remove("sig_set");
        let pid = domain_digest("osg", "party", &pv).unwrap();
        party.sig_set = vec![
            SignatureObj::sign(&self.reg_sk, "osg", DOMAIN_SIG, &pid),
            SignatureObj::sign(&self.party_sk, "osg", DOMAIN_SIG, &pid),
        ];

        vec![
            LedgerEntry {
                time: "2025-01-01T00:00:00Z".into(),
                record: serde_json::to_value(&gen).unwrap(),
            },
            LedgerEntry {
                time: "2025-01-01T00:05:00Z".into(),
                record: serde_json::to_value(&party).unwrap(),
            },
        ]
    }
}

fn sign_obj_without(mut v: Value, kind: &str, drop: &[&str], signers: &[&SecretKey]) -> Value {
    for d in drop {
        v.as_object_mut().unwrap().remove(*d);
    }
    let id = domain_digest("osg", kind, &v).unwrap();
    let sigs: Vec<SignatureObj> = signers
        .iter()
        .map(|s| SignatureObj::sign(s, "osg", DOMAIN_SIG, &id))
        .collect();
    if drop.contains(&"sig_set") {
        v.as_object_mut()
            .unwrap()
            .insert("sig_set".into(), serde_json::to_value(sigs).unwrap());
    } else {
        v.as_object_mut()
            .unwrap()
            .insert("sig".into(), serde_json::to_value(&sigs[0]).unwrap());
    }
    v
}

#[test]
fn test_01_auto_judgment_l5_notarized_and_wasm_parity() {
    let w = UtopiaWorld::new();
    let eval_at = "2026-07-01T12:00:00Z";
    let eval_ts = parse_utc_timestamp(eval_at).unwrap() as u64;
    let facts = w.standard_facts("2026-07-01T11:30:00Z");

    // On 2026-07-01, Act Beta has closed U01 to L5 and added temporary surcharge -> 135000.00 CRD.
    let out = evaluate_auto_judgment(&AutoJudgmentRequest {
        charter: &w.charter,
        bundle: &w.bundle,
        engine_wasm_sha256: &w.engine_wasm_sha256,
        portals: std::slice::from_ref(&w.portal),
        policies_by_digest: &w.policies_map(),
        facts: &facts,
        revocations: &[],
        extra_keys: &w.extra_keys,
        subject_id: "ent:acme",
        as_of_date: "2026-07-01",
        evaluated_at: eval_at,
        outcome_field: "required_bond_crd",
    })
    .unwrap();

    assert_eq!(out.mode, "automatic");
    assert_eq!(out.outcome.as_deref(), Some("135000.00"));
    assert!(out.escalation_reasons.is_empty());
    assert_eq!(out.provenance.len(), 3);
    assert_eq!(
        out.limitations.len(),
        MANDATORY_LIMITATIONS.len() + DECISIONS_LIMITATIONS.len()
    );

    // Full all-the-way-down Level 4 tech notarization of the evaluation receipt.
    let stack = StackPin {
        engine_wasm_sha256: Some(w.engine_wasm_sha256.clone()),
        bundle_sha256: Some(w.bundle.sha256.clone()),
        model_digest: None,
        input_refs: out
            .provenance
            .iter()
            .map(|p| InputRef {
                fact_id: p.fact_id.clone(),
                portal_id: p.portal_id.clone(),
                policy_digest: p.policy_digest.clone(),
            })
            .collect(),
    };
    let receipt_notarization =
        w.notarize(&out.trace_digest, "receipt", eval_at, eval_ts + 5, Some(stack));
    let report =
        verify_notarization(&receipt_notarization, &w.policy, &w.extra_keys, Some(true));
    assert!(report.policy_passed, "failures: {:?}", report.failures);
    assert_eq!(report.trust_level, Some(4));
    assert_eq!(report.accepted_measurements, vec![w.asic_measurement.clone()]);
    assert_eq!(report.properties.cosigned, PropertyState::True);

    // Open case on DecisionLedger -> dispute_window -> automatic finality after 86400s.
    let mut entries = w.genesis_and_party_entries();
    let case_rec = CaseRecord {
        schema: "osg.case/1".into(),
        case_id: "CASE-L5-001".into(),
        charter_id: "UTOPIA-BOND-V1".into(),
        opened_by: "party".into(),
        party: "REG-1/acme".into(),
        as_of_date: "2026-07-01".into(),
        facts_digest: out.facts_digest.clone(),
        fact_ids: out.fact_ids.clone(),
        auto_judgment: Some(AutoJudgmentAttachment {
            mode: "automatic".into(),
            execution_class: "E3".into(),
            outcome: out.outcome.clone(),
            trace_digest: out.trace_digest.clone(),
            escalation_reasons: vec![],
            notarization: Some(receipt_notarization.clone()),
        }),
        sig_set: vec![],
    };
    let signed_case = sign_obj_without(
        serde_json::to_value(&case_rec).unwrap(),
        "case",
        &["sig_set"],
        &[&w.party_sk],
    );
    entries.push(LedgerEntry {
        time: eval_at.into(),
        record: signed_case,
    });

    let mut ledger = DecisionLedger::new();
    let outcomes = ledger.replay(&entries, &w.extra_keys);
    assert!(outcomes.iter().all(|o| o.accepted), "{outcomes:?}");

    let mid_t = parse_utc_timestamp("2026-07-01T18:00:00Z").unwrap();
    let st_mid = ledger.status("CASE-L5-001", mid_t).unwrap();
    assert_eq!(st_mid.stage, "dispute_window");
    assert!(!st_mid.final_reached);

    let fin_t = parse_utc_timestamp("2026-07-02T12:00:00Z").unwrap();
    let st_fin = ledger.status("CASE-L5-001", fin_t).unwrap();
    assert_eq!(st_fin.stage, "final");
    assert_eq!(st_fin.finality_mode.as_deref(), Some("automatic"));
    assert_eq!(st_fin.outcome.as_deref(), Some("135000.00"));
    assert!(st_fin.final_reached);

    // Verify exact Wasm handler parity for both auto-judgment and ledger replay.
    let wasm_req = json!({
        "charter": w.charter,
        "bundle": {
            "bundle_format_version": w.bundle.bundle_format_version,
            "sha256": w.bundle.sha256,
            "files": {
                "jurisdiction_json": w.bundle.files.jurisdiction_json,
                "rule_json": w.bundle.files.rule_json,
                "constants_jsonl": w.bundle.files.constants_jsonl,
                "forks_jsonl": w.bundle.files.forks_jsonl,
                "evidence_jsonl": w.bundle.files.evidence_jsonl,
                "provisions_jsonl": w.bundle.files.provisions_jsonl,
                "versions": w.bundle.files.versions.iter().map(|v| json!({"name": v.name, "content": v.content})).collect::<Vec<_>>(),
            }
        },
        "engine_wasm_sha256": w.engine_wasm_sha256,
        "portals": [w.portal],
        "policies": [w.policy],
        "facts": facts,
        "extra_keys_hex": [pubkey_hex(&w.asic_dev_sk.public())],
        "subject_id": "ent:acme",
        "as_of_date": "2026-07-01",
        "evaluated_at": eval_at,
        "outcome_field": "required_bond_crd"
    });
    let wasm_out: Value = serde_json::from_str(
        &handle_evaluate_auto_judgment(serde_json::to_string(&wasm_req).unwrap().as_bytes()).unwrap(),
    )
    .unwrap();
    assert_eq!(wasm_out["mode"], "automatic");
    assert_eq!(wasm_out["outcome"], "135000.00");

    let replay_req = json!({
        "entries": entries,
        "extra_keys_hex": [pubkey_hex(&w.asic_dev_sk.public())],
        "queries": [{"case_id": "CASE-L5-001", "at": "2026-07-02T12:00:00Z"}]
    });
    let replay_out: Value = serde_json::from_str(
        &handle_replay_decision_ledger(serde_json::to_string(&replay_req).unwrap().as_bytes()).unwrap(),
    )
    .unwrap();
    assert_eq!(replay_out["statuses"][0]["stage"], "final");
    assert_eq!(replay_out["statuses"][0]["finality_mode"], "automatic");
}

#[test]
fn test_02_fork_escalation_beacon_panel_court_deviation_and_order() {
    let w = UtopiaWorld::new();
    let eval_at = "2025-06-01T12:00:00Z";
    let facts = w.standard_facts("2025-06-01T11:30:00Z");

    // 1. On 2025-06-01, U01 is open at L2 (< min_support_level 5) -> fail-closed escalation.
    let esc = evaluate_auto_judgment(&AutoJudgmentRequest {
        charter: &w.charter,
        bundle: &w.bundle,
        engine_wasm_sha256: &w.engine_wasm_sha256,
        portals: std::slice::from_ref(&w.portal),
        policies_by_digest: &w.policies_map(),
        facts: &facts,
        revocations: &[],
        extra_keys: &w.extra_keys,
        subject_id: "ent:acme",
        as_of_date: "2025-06-01",
        evaluated_at: eval_at,
        outcome_field: "required_bond_crd",
    })
    .unwrap();
    assert_eq!(esc.mode, "escalated");
    assert!(esc.outcome.is_none());
    assert!(esc.escalation_reasons.contains(&"insufficient_support_level".to_string()));
    assert_eq!(esc.escalation_level, Some(1));

    // 2. Also verify L0 ghost escalation on pre-2024 date.
    let facts_2023 = vec![
        w.make_fact("ent:acme", "entity_class", json!("standard"), "2025-06-01T11:30:00Z", "2020-01-01", None),
        w.make_fact("ent:acme", "license_tags", json!(["custody"]), "2025-06-01T11:30:00Z", "2020-01-01", None),
        w.make_fact("ent:acme", "risk_band", json!("normal"), "2025-06-01T11:30:00Z", "2020-01-01", None),
    ];
    let ghost_esc = evaluate_auto_judgment(&AutoJudgmentRequest {
        charter: &w.charter,
        bundle: &w.bundle,
        engine_wasm_sha256: &w.engine_wasm_sha256,
        portals: std::slice::from_ref(&w.portal),
        policies_by_digest: &w.policies_map(),
        facts: &facts_2023,
        revocations: &[],
        extra_keys: &w.extra_keys,
        subject_id: "ent:acme",
        as_of_date: "2023-06-01",
        evaluated_at: eval_at,
        outcome_field: "required_bond_crd",
    })
    .unwrap();
    assert_eq!(ghost_esc.mode, "escalated");
    assert!(ghost_esc.escalation_reasons.contains(&"ghost_unsupported".to_string()));

    // 3. Full escalated case -> beacon draw -> unattested run refused -> attested runs accepted ->
    //    unargued deviation refused -> argued deviation accepted -> appeal -> Supreme Court order.
    let mut entries = w.genesis_and_party_entries();
    let case_rec = CaseRecord {
        schema: "osg.case/1".into(),
        case_id: "CASE-ESC-002".into(),
        charter_id: "UTOPIA-BOND-V1".into(),
        opened_by: "party".into(),
        party: "REG-1/acme".into(),
        as_of_date: "2025-06-01".into(),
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
    entries.push(LedgerEntry {
        time: eval_at.into(),
        record: sign_obj_without(
            serde_json::to_value(&case_rec).unwrap(),
            "case",
            &["sig_set"],
            &[&w.party_sk],
        ),
    });

    // Publish beacon strictly after case opening to draw 2 operators.
    let beacon_val = sha256_hex(b"utopia-beacon-round-42");
    let beacon_rec = BeaconRoundRecord {
        schema: "osg.beacon/1".into(),
        network: "osg:utopia-v1".into(),
        round: 42,
        value: beacon_val,
        sig: SignatureObj {
            alg: "ed25519".into(),
            key_id: String::new(),
            value: String::new(),
        },
    };
    entries.push(LedgerEntry {
        time: "2025-06-01T12:10:00Z".into(),
        record: sign_obj_without(
            serde_json::to_value(&beacon_rec).unwrap(),
            "beacon",
            &["sig"],
            &[&w.beacon_sk],
        ),
    });

    let mut ledger = DecisionLedger::new();
    let res0 = ledger.replay(&entries, &w.extra_keys);
    assert!(res0.iter().all(|o| o.accepted), "{res0:?}");
    let st_drawn = ledger
        .status("CASE-ESC-002", parse_utc_timestamp("2025-06-01T12:15:00Z").unwrap())
        .unwrap();
    let drawn = &st_drawn.judgments[0].panel;
    assert_eq!(drawn.len(), 2);

    let op_key_for = |id: &str| match id {
        "OP-1" => &w.op1_sk,
        "OP-2" => &w.op2_sk,
        _ => &w.op3_sk,
    };

    // Negative check: unattested panel run MUST be refused at entry.
    let mut bad_run = PanelRunRecord {
        schema: "osg.panel-run/1".into(),
        case_id: "CASE-ESC-002".into(),
        level: 1,
        operator_id: drawn[0].clone(),
        input_digest: esc.facts_digest.clone(),
        salt: None,
        inference_proof_ids: vec![],
        runs: vec![ModelRunItem {
            model_id: "osg-bond-v1".into(),
            model_digest: w.model_digest.clone(),
            outcome: "75000.00".into(),
            reasons_digest: format!("sha256:{}", sha256_hex(b"reduced_rate")),
        }],
        sig: SignatureObj { alg: "ed25519".into(), key_id: String::new(), value: String::new() },
        notarization: Notarization {
            schema: "osg.notarization/1".into(),
            subject_id: format!("sha256:{}", sha256_hex(b"fake")),
            subject_kind: "panel_run".into(),
            notarized_at: "2025-06-01T13:00:00Z".into(),
            signers: vec![],
            stack: None,
            anchors: vec![],
            attestations: vec![],
            cosignatures: vec![],
            chain_anchors: vec![],
        },
    };
    let mut brv = serde_json::to_value(&bad_run).unwrap();
    brv.as_object_mut().unwrap().remove("sig");
    brv.as_object_mut().unwrap().remove("notarization");
    let bad_rid = domain_digest("osg", "panel-run", &brv).unwrap();
    bad_run.sig = SignatureObj::sign(op_key_for(&drawn[0]), "osg", DOMAIN_SIG, &bad_rid);
    bad_run.notarization.subject_id = bad_rid;
    let bad_err = ledger.apply_entry(
        &LedgerEntry {
            time: "2025-06-01T13:00:00Z".into(),
            record: serde_json::to_value(&bad_run).unwrap(),
        },
        &w.extra_keys,
    );
    assert!(bad_err.is_err(), "unattested panel run must be refused");

    // Submit 2 fully attested panel runs (75000.00 and 75000.00 -> median = 75000.00).
    for (idx, op_id) in drawn.iter().enumerate() {
        let rt = if idx == 0 { "2025-06-01T13:05:00Z" } else { "2025-06-01T13:10:00Z" };
        let rts = parse_utc_timestamp(rt).unwrap() as u64;
        let mut pr = PanelRunRecord {
            schema: "osg.panel-run/1".into(),
            case_id: "CASE-ESC-002".into(),
            level: 1,
            operator_id: op_id.clone(),
            input_digest: esc.facts_digest.clone(),
            salt: None,
        inference_proof_ids: vec![],
        runs: vec![ModelRunItem {
                model_id: "osg-bond-v1".into(),
                model_digest: w.model_digest.clone(),
                outcome: "75000.00".into(),
                reasons_digest: format!("sha256:{}", sha256_hex(b"reduced_rate")),
            }],
            sig: SignatureObj { alg: "ed25519".into(), key_id: String::new(), value: String::new() },
            notarization: Notarization {
                schema: "osg.notarization/1".into(),
                subject_id: String::new(),
                subject_kind: "panel_run".into(),
                notarized_at: rt.into(),
                signers: vec![],
                stack: None,
                anchors: vec![],
                attestations: vec![],
                cosignatures: vec![],
            chain_anchors: vec![],
            },
        };
        let mut prv = serde_json::to_value(&pr).unwrap();
        prv.as_object_mut().unwrap().remove("sig");
        prv.as_object_mut().unwrap().remove("notarization");
        let rid = domain_digest("osg", "panel-run", &prv).unwrap();
        pr.sig = SignatureObj::sign(op_key_for(op_id), "osg", DOMAIN_SIG, &rid);
        pr.notarization = w.notarize(&rid, "panel_run", rt, rts + 2, None);
        ledger
            .apply_entry(
                &LedgerEntry {
                    time: rt.into(),
                    record: serde_json::to_value(&pr).unwrap(),
                },
                &w.extra_keys,
            )
            .unwrap();
    }

    // Negative check: departing from aggregate 75000.00 to 125000.00 WITHOUT deviation.reasons fails.
    let unargued_dec = DecisionRecord {
        schema: "osg.decision/1".into(),
        case_id: "CASE-ESC-002".into(),
        level: 1,
        outcome: "125000.00".into(),
        reasons: "Agency applies full bond rate.".into(),
        cited_provisions: vec!["act_alpha_2025:art.1".into()],
        deviation: None,
        sig_set: vec![],
        notarization: None,
    };
    let mut udv = serde_json::to_value(&unargued_dec).unwrap();
    let ud_id = {
        let mut tmp = udv.clone();
        tmp.as_object_mut().unwrap().remove("sig_set");
        tmp.as_object_mut().unwrap().remove("notarization");
        domain_digest("osg", "decision", &tmp).unwrap()
    };
    udv.as_object_mut().unwrap().insert(
        "sig_set".into(),
        serde_json::to_value(vec![SignatureObj::sign(&w.agency_sk, "osg", DOMAIN_SIG, &ud_id)]).unwrap(),
    );
    assert!(ledger
        .apply_entry(
            &LedgerEntry {
                time: "2025-06-02T10:00:00Z".into(),
                record: udv,
            },
            &w.extra_keys
        )
        .is_err());

    // Positive: Level 1 decision WITH explicit deviation.reasons succeeds.
    let mut argued_dec = unargued_dec;
    argued_dec.deviation = Some(DeviationSpec {
        reasons: "Full statutory text governs until binding amendment resolves U01.".into(),
    });
    let mut adv = serde_json::to_value(&argued_dec).unwrap();
    let ad_id = {
        let mut tmp = adv.clone();
        tmp.as_object_mut().unwrap().remove("sig_set");
        tmp.as_object_mut().unwrap().remove("notarization");
        domain_digest("osg", "decision", &tmp).unwrap()
    };
    adv.as_object_mut().unwrap().insert(
        "sig_set".into(),
        serde_json::to_value(vec![SignatureObj::sign(&w.agency_sk, "osg", DOMAIN_SIG, &ad_id)]).unwrap(),
    );
    ledger
        .apply_entry(
            &LedgerEntry {
                time: "2025-06-02T10:05:00Z".into(),
                record: adv,
            },
            &w.extra_keys,
        )
        .unwrap();

    // Unauthorized Level 1 agency trying to emit court_order MUST fail.
    let unauth_order = CourtOrderRecord {
        schema: "osg.court-order/1".into(),
        order_id: "ORD-BAD".into(),
        case_id: "CASE-ESC-002".into(),
        level: 1,
        authority_id: "UTOPIA-AGENCY".into(),
        order_kind: "closure".into(),
        fork_id: Some("U01_bond_multiplier".into()),
        court_flag: None,
        closure: Some(json!({
            "operation": "resolve",
            "act": "ORD-BAD",
            "author": "UTOPIA-AGENCY",
            "scope": "everyone",
            "valid_from": "2025-06-02",
            "source": "https://example.invalid/bad"
        })),
        sig_set: vec![],
        notarization: w.notarize(&format!("sha256:{}", sha256_hex(b"bad")), "court_order", "2025-06-02T10:10:00Z", 1748859000, None),
    };
    assert!(ledger
        .apply_entry(
            &LedgerEntry {
                time: "2025-06-02T10:10:00Z".into(),
                record: serde_json::to_value(&unauth_order).unwrap(),
            },
            &w.extra_keys
        )
        .is_err());

    // Party appeals to Level 2 (SUPREME-COURT) within 3-day appeal window.
    let appeal = AppealRecord {
        schema: "osg.appeal/1".into(),
        case_id: "CASE-ESC-002".into(),
        from_level: 1,
        grounds: "U01 reduced_rate applies to standard custody entities.".into(),
        sig: SignatureObj { alg: "ed25519".into(), key_id: String::new(), value: String::new() },
    };
    ledger
        .apply_entry(
            &LedgerEntry {
                time: "2025-06-03T09:00:00Z".into(),
                record: sign_obj_without(
                    serde_json::to_value(&appeal).unwrap(),
                    "appeal",
                    &["sig"],
                    &[&w.party_sk],
                ),
            },
            &w.extra_keys,
        )
        .unwrap();

    // Supreme Court decides Level 2 (final) and emits notarized Module 01 closure (scope: everyone).
    let sc_dec = DecisionRecord {
        schema: "osg.decision/1".into(),
        case_id: "CASE-ESC-002".into(),
        level: 2,
        outcome: "75000.00".into(),
        reasons: "Supreme Court resolves U01 in favor of reduced_rate erga omnes.".into(),
        cited_provisions: vec!["act_alpha_2025:art.3".into()],
        deviation: None,
        sig_set: vec![],
        notarization: None,
    };
    let mut scv = serde_json::to_value(&sc_dec).unwrap();
    let sc_id = {
        let mut tmp = scv.clone();
        tmp.as_object_mut().unwrap().remove("sig_set");
        tmp.as_object_mut().unwrap().remove("notarization");
        domain_digest("osg", "decision", &tmp).unwrap()
    };
    scv.as_object_mut().unwrap().insert(
        "sig_set".into(),
        serde_json::to_value(vec![SignatureObj::sign(&w.court_sk, "osg", DOMAIN_SIG, &sc_id)]).unwrap(),
    );
    ledger
        .apply_entry(
            &LedgerEntry {
                time: "2025-06-05T15:00:00Z".into(),
                record: scv,
            },
            &w.extra_keys,
        )
        .unwrap();

    let ord_t = "2025-06-05T15:05:00Z";
    let ord_ts = parse_utc_timestamp(ord_t).unwrap() as u64;
    let mut order = CourtOrderRecord {
        schema: "osg.court-order/1".into(),
        order_id: "SC-ORD-2025-01".into(),
        case_id: "CASE-ESC-002".into(),
        level: 2,
        authority_id: "SUPREME-COURT".into(),
        order_kind: "closure".into(),
        fork_id: Some("U01_bond_multiplier".into()),
        court_flag: None,
        closure: Some(json!({
            "operation": "resolve",
            "act": "SC-ORD-2025-01",
            "author": "SUPREME-COURT",
            "scope": "everyone",
            "valid_from": "2025-06-05",
            "effect_start": "2025-06-05",
            "source": "https://example.invalid/sc-ord-2025-01",
            "target_branch": "reduced_rate"
        })),
        sig_set: vec![],
        notarization: Notarization {
            schema: "osg.notarization/1".into(),
            subject_id: String::new(),
            subject_kind: "court_order".into(),
            notarized_at: ord_t.into(),
            signers: vec![],
            stack: None,
            anchors: vec![],
            attestations: vec![],
            cosignatures: vec![],
            chain_anchors: vec![],
        },
    };
    let mut ov = serde_json::to_value(&order).unwrap();
    ov.as_object_mut().unwrap().remove("sig_set");
    ov.as_object_mut().unwrap().remove("notarization");
    let oid = domain_digest("osg", "court-order", &ov).unwrap();
    order.sig_set = vec![SignatureObj::sign(&w.court_sk, "osg", DOMAIN_SIG, &oid)];
    order.notarization = w.notarize(&oid, "court_order", ord_t, ord_ts + 2, None);
    ledger
        .apply_entry(
            &LedgerEntry {
                time: ord_t.into(),
                record: serde_json::to_value(&order).unwrap(),
            },
            &w.extra_keys,
        )
        .unwrap();

    // Also emit a one_party court_flag order and verify closes_globally == false.
    let flag_t = "2025-06-05T15:10:00Z";
    let flag_ts = parse_utc_timestamp(flag_t).unwrap() as u64;
    let mut flag_order = CourtOrderRecord {
        schema: "osg.court-order/1".into(),
        order_id: "SC-FLAG-2025-02".into(),
        case_id: "CASE-ESC-002".into(),
        level: 2,
        authority_id: "SUPREME-COURT".into(),
        order_kind: "court_flag".into(),
        fork_id: Some("U01_bond_multiplier".into()),
        court_flag: Some(json!({
            "object": "fork:U01_bond_multiplier",
            "effect": "upheld",
            "scope": "everyone",
            "interval": {"start": "2025-06-05", "end": null},
            "case": "CASE-ESC-002",
            "source": "https://example.invalid/sc-ord-2025-01"
        })),
        closure: None,
        sig_set: vec![],
        notarization: Notarization {
            schema: "osg.notarization/1".into(),
            subject_id: String::new(),
            subject_kind: "court_order".into(),
            notarized_at: flag_t.into(),
            signers: vec![],
            stack: None,
            anchors: vec![],
            attestations: vec![],
            cosignatures: vec![],
            chain_anchors: vec![],
        },
    };
    let mut fv = serde_json::to_value(&flag_order).unwrap();
    fv.as_object_mut().unwrap().remove("sig_set");
    fv.as_object_mut().unwrap().remove("notarization");
    let fid = domain_digest("osg", "court-order", &fv).unwrap();
    flag_order.sig_set = vec![SignatureObj::sign(&w.court_sk, "osg", DOMAIN_SIG, &fid)];
    flag_order.notarization = w.notarize(&fid, "court_order", flag_t, flag_ts + 2, None);
    ledger
        .apply_entry(
            &LedgerEntry {
                time: flag_t.into(),
                record: serde_json::to_value(&flag_order).unwrap(),
            },
            &w.extra_keys,
        )
        .unwrap();

    let final_st = ledger
        .status("CASE-ESC-002", parse_utc_timestamp("2025-06-06T00:00:00Z").unwrap())
        .unwrap();
    assert_eq!(final_st.stage, "final");
    assert_eq!(final_st.finality_mode.as_deref(), Some("adjudicated"));
    assert_eq!(final_st.outcome.as_deref(), Some("75000.00"));
    assert_eq!(final_st.deviations.len(), 1);
    assert_eq!(final_st.deviations[0].by, "decision");
    assert_eq!(final_st.deviations[0].aggregate, "75000.00");
    assert_eq!(final_st.deviations[0].outcome, "125000.00");
    assert_eq!(final_st.court_orders.len(), 2);
    assert!(final_st.court_orders[0].closes_globally);
    assert!(!final_st.court_orders[1].closes_globally);
}

#[test]
fn test_03_portal_staleness_revocation_conflict_and_supersession() {
    let w = UtopiaWorld::new();
    let policies = w.policies_map();
    let at_ts = parse_utc_timestamp("2026-07-01T12:00:00Z").unwrap();

    // 1. Stale fact (> 7200s old) rejected fail-closed.
    let mut stale_facts = w.standard_facts("2026-07-01T11:30:00Z");
    stale_facts[0] = w.make_fact("ent:acme", "entity_class", json!("standard"), "2026-07-01T09:00:00Z", "2024-01-01", None);
    let err = verify_portal_facts(&PortalVerifyRequest {
        portals: std::slice::from_ref(&w.portal),
        policies_by_digest: &policies,
        required_portals: &w.charter.required_portals,
        facts: &stale_facts,
        revocations: &[],
        extra_keys: &w.extra_keys,
        subject_id: "ent:acme",
        as_of_date: "2026-07-01",
        at_ts,
    })
    .unwrap_err();
    assert!(matches!(err, PortalError::StaleFact { ref field, .. } if field == "entity_class"));

    // 2. Revoked fact rejected fail-closed.
    let fresh = w.standard_facts("2026-07-01T11:30:00Z");
    let mut rev = FactRevocation {
        schema: "osg.fact-revocation/1".into(),
        portal_id: "utopia.registry".into(),
        publisher_id: "UTOPIA-REG".into(),
        fact_id: fresh[1].fact_id.clone(),
        revoked_at: "2026-07-01T11:45:00Z".into(),
        reason: "License tag suspended pending audit".into(),
        sig_set: vec![],
    };
    let rev_id = rev.compute_id().unwrap();
    rev.sig_set = vec![SignatureObj::sign(&w.portal_pub_sk, "osg", DOMAIN_SIG, &rev_id)];
    let err_rev = verify_portal_facts(&PortalVerifyRequest {
        portals: std::slice::from_ref(&w.portal),
        policies_by_digest: &policies,
        required_portals: &w.charter.required_portals,
        facts: &fresh,
        revocations: &[rev],
        extra_keys: &w.extra_keys,
        subject_id: "ent:acme",
        as_of_date: "2026-07-01",
        at_ts,
    })
    .unwrap_err();
    assert!(matches!(err_rev, PortalError::RevokedFact { ref field, .. } if field == "license_tags"));

    // 3. Conflicting active facts rejected fail-closed.
    let mut conflicting = w.standard_facts("2026-07-01T11:30:00Z");
    conflicting.push(w.make_fact("ent:acme", "risk_band", json!("high"), "2026-07-01T11:35:00Z", "2024-01-01", None));
    let err_conf = verify_portal_facts(&PortalVerifyRequest {
        portals: std::slice::from_ref(&w.portal),
        policies_by_digest: &policies,
        required_portals: &w.charter.required_portals,
        facts: &conflicting,
        revocations: &[],
        extra_keys: &w.extra_keys,
        subject_id: "ent:acme",
        as_of_date: "2026-07-01",
        at_ts,
    })
    .unwrap_err();
    assert!(matches!(err_conf, PortalError::ConflictingFacts { ref field, .. } if field == "risk_band"));

    // 4. Superseding fact cleanly replaces old value with zero conflict.
    let mut superseded = w.standard_facts("2026-07-01T11:30:00Z");
    let old_risk_id = superseded[2].fact_id.clone();
    superseded.push(w.make_fact(
        "ent:acme",
        "risk_band",
        json!("high"),
        "2026-07-01T11:40:00Z",
        "2024-01-01",
        Some(old_risk_id),
    ));
    let snap = verify_portal_facts(&PortalVerifyRequest {
        portals: std::slice::from_ref(&w.portal),
        policies_by_digest: &policies,
        required_portals: &w.charter.required_portals,
        facts: &superseded,
        revocations: &[],
        extra_keys: &w.extra_keys,
        subject_id: "ent:acme",
        as_of_date: "2026-07-01",
        at_ts,
    })
    .unwrap();
    assert_eq!(snap.facts["risk_band"], json!("high"));
}

#[test]
fn test_04_rito_dispute_challenge_and_silence_semantics() {
    let w = UtopiaWorld::new();
    let eval_at = "2026-07-01T12:00:00Z";
    let eval_ts = parse_utc_timestamp(eval_at).unwrap() as u64;
    let facts = w.standard_facts("2026-07-01T11:30:00Z");
    let out = evaluate_auto_judgment(&AutoJudgmentRequest {
        charter: &w.charter,
        bundle: &w.bundle,
        engine_wasm_sha256: &w.engine_wasm_sha256,
        portals: std::slice::from_ref(&w.portal),
        policies_by_digest: &w.policies_map(),
        facts: &facts,
        revocations: &[],
        extra_keys: &w.extra_keys,
        subject_id: "ent:acme",
        as_of_date: "2026-07-01",
        evaluated_at: eval_at,
        outcome_field: "required_bond_crd",
    })
    .unwrap();

    let notarization = w.notarize(&out.trace_digest, "receipt", eval_at, eval_ts + 5, None);
    let mut entries = w.genesis_and_party_entries();
    let case_rec = CaseRecord {
        schema: "osg.case/1".into(),
        case_id: "CASE-CHAL-004".into(),
        charter_id: "UTOPIA-BOND-V1".into(),
        opened_by: "party".into(),
        party: "REG-1/acme".into(),
        as_of_date: "2026-07-01".into(),
        facts_digest: out.facts_digest.clone(),
        fact_ids: out.fact_ids.clone(),
        auto_judgment: Some(AutoJudgmentAttachment {
            mode: "automatic".into(),
            execution_class: "E3".into(),
            outcome: out.outcome.clone(),
            trace_digest: out.trace_digest.clone(),
            escalation_reasons: vec![],
            notarization: Some(notarization),
        }),
        sig_set: vec![],
    };
    entries.push(LedgerEntry {
        time: eval_at.into(),
        record: sign_obj_without(
            serde_json::to_value(&case_rec).unwrap(),
            "case",
            &["sig_set"],
            &[&w.party_sk],
        ),
    });

    // Party files challenge inside 24h dispute window -> suspends auto finality, escalates to Level 1.
    let chal = ChallengeRecord {
        schema: "osg.challenge/1".into(),
        case_id: "CASE-CHAL-004".into(),
        grounds: "factual_dispute".into(),
        evidence_digest: Some(format!("sha256:{}", sha256_hex(b"dispute-brief"))),
        challenger: "party".into(),
        sig: SignatureObj { alg: "ed25519".into(), key_id: String::new(), value: String::new() },
    };
    entries.push(LedgerEntry {
        time: "2026-07-01T18:00:00Z".into(),
        record: sign_obj_without(
            serde_json::to_value(&chal).unwrap(),
            "challenge",
            &["sig"],
            &[&w.party_sk],
        ),
    });

    let mut ledger = DecisionLedger::new();
    let res = ledger.replay(&entries, &w.extra_keys);
    assert!(res.iter().all(|o| o.accepted), "{res:?}");

    // Immediately after challenge: Level 1 awaiting decision.
    let st1 = ledger
        .status("CASE-CHAL-004", parse_utc_timestamp("2026-07-02T00:00:00Z").unwrap())
        .unwrap();
    assert_eq!(st1.stage, "awaiting_decision");
    assert_eq!(st1.level, 1);

    // After 5 days silence at Level 1 (on_silence=escalate) -> Level 2 awaiting decision.
    let st2 = ledger
        .status("CASE-CHAL-004", parse_utc_timestamp("2026-07-07T00:00:00Z").unwrap())
        .unwrap();
    assert_eq!(st2.stage, "awaiting_decision");
    assert_eq!(st2.level, 2);
    assert_eq!(st2.history[0].silence.as_deref(), Some("escalate"));

    // After 10 more days silence at Level 2 (on_silence=upheld) -> final upholding 135000.00!
    let st3 = ledger
        .status("CASE-CHAL-004", parse_utc_timestamp("2026-07-17T00:00:00Z").unwrap())
        .unwrap();
    assert_eq!(st3.stage, "final");
    assert_eq!(st3.level, 2);
    assert_eq!(st3.outcome.as_deref(), Some("135000.00"));
    assert_eq!(st3.history[1].silence.as_deref(), Some("upheld"));
}

#[test]
fn test_05_all_the_way_down_attestation_nitro_and_negatives() {
    let w = UtopiaWorld::new();
    let subject_id = format!("sha256:{}", sha256_hex(b"utopia-nitro-subject"));
    let t_secs = parse_utc_timestamp("2026-07-01T12:00:00Z").unwrap();

    // Real P-384 Nitro CA + leaf + COSE_Sign1 positive verification.
    let root_p384 = P384SigningKey::from_bytes(&[0x11u8; 48].into()).unwrap();
    let leaf_p384 = P384SigningKey::from_bytes(&[0x22u8; 48].into()).unwrap();
    let root_der = build_p384_cert(1, "Nitro Test Root", "Nitro Test Root", root_p384.verifying_key(), &root_p384, true);
    let leaf_der = build_p384_cert(2, "Nitro Test Root", "Nitro Enclave Leaf", leaf_p384.verifying_key(), &root_p384, false);
    let pcr0 = [0xAAu8; 48];
    let pcr1 = [0xBBu8; 48];
    let pcr2 = [0xCCu8; 48];
    let expected_meas = format!(
        "nitro:sha384:{}:{}:{}",
        hex_encode(&pcr0),
        hex_encode(&pcr1),
        hex_encode(&pcr2)
    );

    let nitro_evidence = build_nitro_cose_evidence(
        &root_der,
        &leaf_der,
        &leaf_p384,
        (t_secs as u64) * 1000,
        [pcr0, pcr1, pcr2],
        Some(subject_id.as_bytes().to_vec()),
        None,
    );

    let mut nitro_policy = w.policy.clone();
    nitro_policy.attestations = vec![AttestationPolicy {
        att_type: TYPE_AWS_NITRO.into(),
        measurements: vec![expected_meas.clone()],
        max_age_seconds: 3600,
        trusted_roots_b64: vec![b64_encode(&root_der)],
    }];
    nitro_policy.allowed_engine_digests = vec![w.engine_wasm_sha256.clone()];
    nitro_policy.allowed_bundle_digests = vec![w.bundle.sha256.clone()];

    let mut notar = w.notarize(
        &subject_id,
        "receipt",
        "2026-07-01T12:00:00Z",
        t_secs as u64,
        Some(StackPin {
            engine_wasm_sha256: Some(w.engine_wasm_sha256.clone()),
            bundle_sha256: Some(w.bundle.sha256.clone()),
            model_digest: None,
            input_refs: vec![],
        }),
    );
    notar.attestations = vec![AttestationEntry {
        schema: "envelope.attestation/1".into(),
        att_type: TYPE_AWS_NITRO.into(),
        subject: subject_id.clone(),
        binding: "report-data".into(),
        evidence: nitro_evidence,
        enclave_sig: None,
    }];

    let rep_ok =
        verify_notarization(&notar, &nitro_policy, &w.extra_keys, Some(true));
    assert!(rep_ok.policy_passed, "failures: {:?}", rep_ok.failures);
    assert_eq!(rep_ok.trust_level, Some(4));
    assert_eq!(rep_ok.accepted_measurements, vec![expected_meas]);

    // Negative 1: Debug enclave (all-zero PCR0) MUST fail.
    let debug_evidence = build_nitro_cose_evidence(
        &root_der,
        &leaf_der,
        &leaf_p384,
        (t_secs as u64) * 1000,
        [[0u8; 48], pcr1, pcr2],
        Some(subject_id.as_bytes().to_vec()),
        None,
    );
    let mut bad_debug = notar.clone();
    bad_debug.attestations[0].evidence = debug_evidence;
    let rep_dbg =
        verify_notarization(&bad_debug, &nitro_policy, &w.extra_keys, Some(true));
    assert!(!rep_dbg.policy_passed);
    assert_ne!(rep_dbg.properties.attested, PropertyState::True);

    // Negative 2: Reserved TEE type (amd-sev-snp/1) reports unsupported and NEVER counts.
    let mut bad_reserved = notar.clone();
    bad_reserved.attestations[0].att_type = "amd-sev-snp/1".into();
    let mut res_pol = nitro_policy.clone();
    res_pol.attestations[0].att_type = "amd-sev-snp/1".into();
    let rep_res =
        verify_notarization(&bad_reserved, &res_pol, &w.extra_keys, Some(true));
    assert!(!rep_res.policy_passed);
    assert_ne!(rep_res.properties.attested, PropertyState::True);

    // Negative 3: Unblown ASIC security fuses (0x03 instead of 0x07) MUST fail.
    let asic_ca_sk = sk("utopia/asic-foundry-ca");
    let mask_bytes = sha256_bytes(b"utopia-silicon-photomask-v1");
    let unblown_leaf = build_ed25519_cert(
        9,
        "Utopia Silicon Foundry Root CA",
        "Utopia Open JTAG Device",
        w.asic_dev_sk.public().raw(),
        &asic_ca_sk,
        false,
        vec![
            der_ext(&[1, 3, 6, 1, 3, 20261, 1], false, &mask_bytes),
            der_ext(&[1, 3, 6, 1, 3, 20261, 2], false, b"UTOPIA-SN-BAD"),
            der_ext(&[1, 3, 6, 1, 3, 20261, 3], false, &[0x03]),
        ],
    );
    let mut bad_asic = w.notarize(&subject_id, "receipt", "2026-07-01T12:00:00Z", t_secs as u64, None);
    bad_asic.attestations[0].evidence = b64_encode(&encode_cert_chain_der(&[&w.asic_ca_der, &unblown_leaf]));
    let rep_asic =
        verify_notarization(&bad_asic, &w.policy, &w.extra_keys, Some(true));
    assert!(!rep_asic.policy_passed);
    assert_ne!(rep_asic.properties.attested, PropertyState::True);

    // Negative 4: Tampered engine_wasm_sha256 in stack MUST fail policy.
    let mut bad_stack = notar.clone();
    bad_stack.stack.as_mut().unwrap().engine_wasm_sha256 =
        Some("0000000000000000000000000000000000000000000000000000000000000000".into());
    let rep_stk =
        verify_notarization(&bad_stack, &nitro_policy, &w.extra_keys, Some(true));
    assert!(!rep_stk.policy_passed);

    // Negative 5: Cosigner overlapping subject signer MUST fail cosigned check.
    let mut bad_cosig = notar.clone();
    let self_cs = w
        .asic_dev_sk
        .sign_raw(&sig_message("envelope", DOMAIN_COSIGNATURE, &subject_id));
    bad_cosig.cosignatures = vec![CosignatureEntry {
        schema: "envelope.cosignature/1".into(),
        subject: subject_id.clone(),
        key_id: w.asic_dev_sk.public().key_id(),
        value: b64_encode(&self_cs),
    }];
    let mut self_pol = nitro_policy.clone();
    self_pol.cosigners.keys = vec![pubkey_hex(&w.asic_dev_sk.public())];
    let rep_cs =
        verify_notarization(&bad_cosig, &self_pol, &w.extra_keys, Some(true));
    assert!(!rep_cs.policy_passed);
    assert_ne!(rep_cs.properties.cosigned, PropertyState::True);

    // Negative 6: Strict JSON rejects floats, -0, and duplicate keys.
    assert!(parse_strict_json("{\"x\": 1.5}").is_err());
    assert!(parse_strict_json("{\"x\": -0}").is_err());
    assert!(parse_strict_json("{\"a\": 1, \"a\": 2}").is_err());
}

#[test]
fn test_06_utopia_vector_fixtures_reproduce() {
    let w = UtopiaWorld::new();
    let eval_at = "2026-07-01T12:00:00Z";
    let eval_ts = parse_utc_timestamp(eval_at).unwrap() as u64;
    let facts = w.standard_facts("2026-07-01T11:30:00Z");

    let out = evaluate_auto_judgment(&AutoJudgmentRequest {
        charter: &w.charter,
        bundle: &w.bundle,
        engine_wasm_sha256: &w.engine_wasm_sha256,
        portals: std::slice::from_ref(&w.portal),
        policies_by_digest: &w.policies_map(),
        facts: &facts,
        revocations: &[],
        extra_keys: &w.extra_keys,
        subject_id: "ent:acme",
        as_of_date: "2026-07-01",
        evaluated_at: eval_at,
        outcome_field: "required_bond_crd",
    })
    .unwrap();

    let stack = StackPin {
        engine_wasm_sha256: Some(w.engine_wasm_sha256.clone()),
        bundle_sha256: Some(w.bundle.sha256.clone()),
        model_digest: None,
        input_refs: out
            .provenance
            .iter()
            .map(|p| InputRef {
                fact_id: p.fact_id.clone(),
                portal_id: p.portal_id.clone(),
                policy_digest: p.policy_digest.clone(),
            })
            .collect(),
    };
    let receipt_notar = w.notarize(&out.trace_digest, "receipt", eval_at, eval_ts + 5, Some(stack));

    let notar_req = json!({
        "notarization": receipt_notar,
        "policy": w.policy,
        "keys_hex": [pubkey_hex(&w.asic_dev_sk.public())],
        "inputs_attested": true
    });
    let portal_req = json!({
        "portals": [w.portal],
        "policies": [w.policy],
        "required_portals": w.charter.required_portals,
        "facts": facts,
        "extra_keys_hex": [pubkey_hex(&w.asic_dev_sk.public())],
        "subject_id": "ent:acme",
        "as_of_date": "2026-07-01",
        "at": eval_at
    });
    let aj_req = json!({
        "charter": w.charter,
        "bundle": {
            "bundle_format_version": w.bundle.bundle_format_version,
            "sha256": w.bundle.sha256,
            "files": {
                "jurisdiction_json": w.bundle.files.jurisdiction_json,
                "rule_json": w.bundle.files.rule_json,
                "constants_jsonl": w.bundle.files.constants_jsonl,
                "forks_jsonl": w.bundle.files.forks_jsonl,
                "evidence_jsonl": w.bundle.files.evidence_jsonl,
                "provisions_jsonl": w.bundle.files.provisions_jsonl,
                "versions": w.bundle.files.versions.iter().map(|v| json!({"name": v.name, "content": v.content})).collect::<Vec<_>>(),
            }
        },
        "engine_wasm_sha256": w.engine_wasm_sha256,
        "portals": [w.portal],
        "policies": [w.policy],
        "facts": facts,
        "extra_keys_hex": [pubkey_hex(&w.asic_dev_sk.public())],
        "subject_id": "ent:acme",
        "as_of_date": "2026-07-01",
        "evaluated_at": eval_at,
        "outcome_field": "required_bond_crd"
    });

    let mut entries = w.genesis_and_party_entries();
    let case_rec = CaseRecord {
        schema: "osg.case/1".into(),
        case_id: "CASE-L5-001".into(),
        charter_id: "UTOPIA-BOND-V1".into(),
        opened_by: "party".into(),
        party: "REG-1/acme".into(),
        as_of_date: "2026-07-01".into(),
        facts_digest: out.facts_digest.clone(),
        fact_ids: out.fact_ids.clone(),
        auto_judgment: Some(AutoJudgmentAttachment {
            mode: "automatic".into(),
            execution_class: "E3".into(),
            outcome: out.outcome.clone(),
            trace_digest: out.trace_digest.clone(),
            escalation_reasons: vec![],
            notarization: Some(receipt_notar.clone()),
        }),
        sig_set: vec![],
    };
    let signed_case = sign_obj_without(
        serde_json::to_value(&case_rec).unwrap(),
        "case",
        &["sig_set"],
        &[&w.party_sk],
    );
    entries.push(LedgerEntry {
        time: eval_at.into(),
        record: signed_case.clone(),
    });
    let ledger_req = json!({
        "entries": entries,
        "extra_keys_hex": [pubkey_hex(&w.asic_dev_sk.public())],
        "queries": [{"case_id": "CASE-L5-001", "at": "2026-07-02T12:00:00Z"}]
    });

    // Sample valid records for all 10 new Draft 2020-12 JSON Schemas.
    let mut pr = PanelRunRecord {
        schema: "osg.panel-run/1".into(),
        case_id: "CASE-ESC-002".into(),
        level: 1,
        operator_id: "OP-1".into(),
        input_digest: out.facts_digest.clone(),
        salt: None,
        inference_proof_ids: vec![],
        runs: vec![ModelRunItem {
            model_id: "osg-bond-v1".into(),
            model_digest: w.model_digest.clone(),
            outcome: "75000.00".into(),
            reasons_digest: format!("sha256:{}", sha256_hex(b"reduced_rate")),
        }],
        sig: SignatureObj { alg: "ed25519".into(), key_id: String::new(), value: String::new() },
        notarization: receipt_notar.clone(),
    };
    let mut prv = serde_json::to_value(&pr).unwrap();
    prv.as_object_mut().unwrap().remove("sig");
    prv.as_object_mut().unwrap().remove("notarization");
    let rid = domain_digest("osg", "panel-run", &prv).unwrap();
    pr.sig = SignatureObj::sign(&w.op1_sk, "osg", DOMAIN_SIG, &rid);
    pr.notarization = w.notarize(&rid, "panel_run", eval_at, eval_ts + 2, None);

    let dec = DecisionRecord {
        schema: "osg.decision/1".into(),
        case_id: "CASE-ESC-002".into(),
        level: 1,
        outcome: "125000.00".into(),
        reasons: "Agency applies full statutory bond rate.".into(),
        cited_provisions: vec!["act_alpha_2025:art.1".into()],
        deviation: Some(DeviationSpec {
            reasons: "Text governs pending binding resolution.".into(),
        }),
        sig_set: vec![SignatureObj::sign(&w.agency_sk, "osg", DOMAIN_SIG, &out.trace_digest)],
        notarization: None,
    };
    let appeal = AppealRecord {
        schema: "osg.appeal/1".into(),
        case_id: "CASE-ESC-002".into(),
        from_level: 1,
        grounds: "Reduced rate applies.".into(),
        sig: SignatureObj::sign(&w.party_sk, "osg", DOMAIN_SIG, &out.trace_digest),
    };
    let mut order = CourtOrderRecord {
        schema: "osg.court-order/1".into(),
        order_id: "SC-ORD-2026-01".into(),
        case_id: "CASE-ESC-002".into(),
        level: 2,
        authority_id: "SUPREME-COURT".into(),
        order_kind: "closure".into(),
        fork_id: Some("U01_bond_multiplier".into()),
        court_flag: None,
        closure: Some(json!({
            "operation": "resolve",
            "act": "SC-ORD-2026-01",
            "author": "SUPREME-COURT",
            "scope": "everyone",
            "valid_from": "2026-07-01",
            "effect_start": "2026-07-01",
            "source": "https://example.invalid/sc-ord-2026-01",
            "target_branch": "reduced_rate"
        })),
        sig_set: vec![],
        notarization: receipt_notar.clone(),
    };
    let mut ov = serde_json::to_value(&order).unwrap();
    ov.as_object_mut().unwrap().remove("sig_set");
    ov.as_object_mut().unwrap().remove("notarization");
    let oid = domain_digest("osg", "court-order", &ov).unwrap();
    order.sig_set = vec![SignatureObj::sign(&w.court_sk, "osg", DOMAIN_SIG, &oid)];
    order.notarization = w.notarize(&oid, "court_order", eval_at, eval_ts + 2, None);

    let schema_samples = json!({
        "assurance_policy.schema.json": w.policy,
        "notarization.schema.json": receipt_notar,
        "portal.schema.json": w.portal,
        "portal_fact.schema.json": facts[0],
        "charter.schema.json": w.charter,
        "decision_case.schema.json": signed_case,
        "panel_run.schema.json": pr,
        "decision.schema.json": dec,
        "appeal.schema.json": appeal,
        "court_order.schema.json": order,
    });

    // Build deterministic interactive workbench pack covering all 4 Modules 02-04 scenarios + live fault injections.
    let bundle_json = json!({
        "bundle_format_version": w.bundle.bundle_format_version,
        "sha256": w.bundle.sha256,
        "files": {
            "jurisdiction_json": w.bundle.files.jurisdiction_json,
            "rule_json": w.bundle.files.rule_json,
            "constants_jsonl": w.bundle.files.constants_jsonl,
            "forks_jsonl": w.bundle.files.forks_jsonl,
            "evidence_jsonl": w.bundle.files.evidence_jsonl,
            "provisions_jsonl": w.bundle.files.provisions_jsonl,
            "versions": w.bundle.files.versions.iter().map(|v| json!({"name": v.name, "content": v.content})).collect::<Vec<_>>(),
        }
    });

    // Scenario 2: Contested L2 fork escalation -> beacon panel -> argued deviation -> appeal -> Supreme Court order.
    let esc_at = "2025-06-01T12:00:00Z";
    let esc_facts = w.standard_facts("2025-06-01T11:30:00Z");
    let esc_out = evaluate_auto_judgment(&AutoJudgmentRequest {
        charter: &w.charter,
        bundle: &w.bundle,
        engine_wasm_sha256: &w.engine_wasm_sha256,
        portals: std::slice::from_ref(&w.portal),
        policies_by_digest: &w.policies_map(),
        facts: &esc_facts,
        revocations: &[],
        extra_keys: &w.extra_keys,
        subject_id: "ent:acme",
        as_of_date: "2025-06-01",
        evaluated_at: esc_at,
        outcome_field: "required_bond_crd",
    })
    .unwrap();
    let esc_aj_req = json!({
        "charter": w.charter,
        "bundle": bundle_json,
        "engine_wasm_sha256": w.engine_wasm_sha256,
        "portals": [w.portal],
        "policies": [w.policy],
        "facts": esc_facts,
        "extra_keys_hex": [pubkey_hex(&w.asic_dev_sk.public())],
        "subject_id": "ent:acme",
        "as_of_date": "2025-06-01",
        "evaluated_at": esc_at,
        "outcome_field": "required_bond_crd"
    });
    let mut esc_entries = w.genesis_and_party_entries();
    let esc_case = CaseRecord {
        schema: "osg.case/1".into(),
        case_id: "CASE-ESC-002".into(),
        charter_id: "UTOPIA-BOND-V1".into(),
        opened_by: "party".into(),
        party: "REG-1/acme".into(),
        as_of_date: "2025-06-01".into(),
        facts_digest: esc_out.facts_digest.clone(),
        fact_ids: esc_out.fact_ids.clone(),
        auto_judgment: Some(AutoJudgmentAttachment {
            mode: "escalated".into(),
            execution_class: "E3".into(),
            outcome: None,
            trace_digest: esc_out.trace_digest.clone(),
            escalation_reasons: esc_out.escalation_reasons.clone(),
            notarization: None,
        }),
        sig_set: vec![],
    };
    esc_entries.push(LedgerEntry {
        time: esc_at.into(),
        record: sign_obj_without(
            serde_json::to_value(&esc_case).unwrap(),
            "case",
            &["sig_set"],
            &[&w.party_sk],
        ),
    });
    let esc_beacon = BeaconRoundRecord {
        schema: "osg.beacon/1".into(),
        network: "osg:utopia-v1".into(),
        round: 42,
        value: sha256_hex(b"utopia-beacon-round-42"),
        sig: SignatureObj { alg: "ed25519".into(), key_id: String::new(), value: String::new() },
    };
    esc_entries.push(LedgerEntry {
        time: "2025-06-01T12:10:00Z".into(),
        record: sign_obj_without(
            serde_json::to_value(&esc_beacon).unwrap(),
            "beacon",
            &["sig"],
            &[&w.beacon_sk],
        ),
    });
    let mut tmp_ledger = DecisionLedger::new();
    let _ = tmp_ledger.replay(&esc_entries, &w.extra_keys);
    let drawn_ops = tmp_ledger
        .status("CASE-ESC-002", parse_utc_timestamp("2025-06-01T12:15:00Z").unwrap())
        .unwrap()
        .judgments[0]
        .panel
        .clone();
    for (idx, op_id) in drawn_ops.iter().enumerate() {
        let rt = if idx == 0 { "2025-06-01T13:05:00Z" } else { "2025-06-01T13:10:00Z" };
        let rts = parse_utc_timestamp(rt).unwrap() as u64;
        let op_sk = match op_id.as_str() {
            "OP-1" => &w.op1_sk,
            "OP-2" => &w.op2_sk,
            _ => &w.op3_sk,
        };
        let mut r = PanelRunRecord {
            schema: "osg.panel-run/1".into(),
            case_id: "CASE-ESC-002".into(),
            level: 1,
            operator_id: op_id.clone(),
            input_digest: esc_out.facts_digest.clone(),
            salt: None,
        inference_proof_ids: vec![],
        runs: vec![ModelRunItem {
                model_id: "osg-bond-v1".into(),
                model_digest: w.model_digest.clone(),
                outcome: "75000.00".into(),
                reasons_digest: format!("sha256:{}", sha256_hex(b"reduced_rate")),
            }],
            sig: SignatureObj { alg: "ed25519".into(), key_id: String::new(), value: String::new() },
            notarization: receipt_notar.clone(),
        };
        let mut rv = serde_json::to_value(&r).unwrap();
        rv.as_object_mut().unwrap().remove("sig");
        rv.as_object_mut().unwrap().remove("notarization");
        let rid = domain_digest("osg", "panel-run", &rv).unwrap();
        r.sig = SignatureObj::sign(op_sk, "osg", DOMAIN_SIG, &rid);
        r.notarization = w.notarize(&rid, "panel_run", rt, rts + 2, None);
        esc_entries.push(LedgerEntry {
            time: rt.into(),
            record: serde_json::to_value(&r).unwrap(),
        });
    }
    let mut esc_entries_unargued = esc_entries.clone();
    let bad_dec = DecisionRecord {
        schema: "osg.decision/1".into(),
        case_id: "CASE-ESC-002".into(),
        level: 1,
        outcome: "125000.00".into(),
        reasons: "Agency applies full statutory bond rate.".into(),
        cited_provisions: vec!["act_alpha_2025:art.1".into()],
        deviation: None,
        sig_set: vec![],
        notarization: None,
    };
    esc_entries_unargued.push(LedgerEntry {
        time: "2025-06-02T10:05:00Z".into(),
        record: sign_obj_without(
            serde_json::to_value(&bad_dec).unwrap(),
            "decision",
            &["sig_set", "notarization"],
            &[&w.agency_sk],
        ),
    });
    let good_dec = DecisionRecord {
        deviation: Some(DeviationSpec {
            reasons: "Full statutory text governs until binding amendment resolves U01.".into(),
        }),
        ..bad_dec
    };
    esc_entries.push(LedgerEntry {
        time: "2025-06-02T10:05:00Z".into(),
        record: sign_obj_without(
            serde_json::to_value(&good_dec).unwrap(),
            "decision",
            &["sig_set", "notarization"],
            &[&w.agency_sk],
        ),
    });
    let esc_appeal = AppealRecord {
        schema: "osg.appeal/1".into(),
        case_id: "CASE-ESC-002".into(),
        from_level: 1,
        grounds: "U01 reduced_rate applies to standard custody entities.".into(),
        sig: SignatureObj { alg: "ed25519".into(), key_id: String::new(), value: String::new() },
    };
    esc_entries.push(LedgerEntry {
        time: "2025-06-03T09:00:00Z".into(),
        record: sign_obj_without(
            serde_json::to_value(&esc_appeal).unwrap(),
            "appeal",
            &["sig"],
            &[&w.party_sk],
        ),
    });
    let sc_dec = DecisionRecord {
        schema: "osg.decision/1".into(),
        case_id: "CASE-ESC-002".into(),
        level: 2,
        outcome: "75000.00".into(),
        reasons: "Supreme Court resolves U01 in favor of reduced_rate erga omnes.".into(),
        cited_provisions: vec!["act_alpha_2025:art.3".into()],
        deviation: None,
        sig_set: vec![],
        notarization: None,
    };
    esc_entries.push(LedgerEntry {
        time: "2025-06-05T15:00:00Z".into(),
        record: sign_obj_without(
            serde_json::to_value(&sc_dec).unwrap(),
            "decision",
            &["sig_set", "notarization"],
            &[&w.court_sk],
        ),
    });
    let ord_t = "2025-06-05T15:05:00Z";
    let ord_ts = parse_utc_timestamp(ord_t).unwrap() as u64;
    let mut esc_order = CourtOrderRecord {
        schema: "osg.court-order/1".into(),
        order_id: "SC-ORD-2025-01".into(),
        case_id: "CASE-ESC-002".into(),
        level: 2,
        authority_id: "SUPREME-COURT".into(),
        order_kind: "closure".into(),
        fork_id: Some("U01_bond_multiplier".into()),
        court_flag: None,
        closure: Some(json!({
            "operation": "resolve",
            "act": "SC-ORD-2025-01",
            "author": "council_utopia",
            "scope": "everyone",
            "valid_from": "2025-06-05",
            "effect_start": "2025-06-05",
            "source": "https://example.invalid/sc-ord-2025-01",
            "target_branch": "reduced_rate"
        })),
        sig_set: vec![],
        notarization: receipt_notar.clone(),
    };
    let mut eov = serde_json::to_value(&esc_order).unwrap();
    eov.as_object_mut().unwrap().remove("sig_set");
    eov.as_object_mut().unwrap().remove("notarization");
    let eoid = domain_digest("osg", "court-order", &eov).unwrap();
    esc_order.sig_set = vec![SignatureObj::sign(&w.court_sk, "osg", DOMAIN_SIG, &eoid)];
    esc_order.notarization = w.notarize(&eoid, "court_order", ord_t, ord_ts + 2, None);
    esc_entries.push(LedgerEntry {
        time: ord_t.into(),
        record: serde_json::to_value(&esc_order).unwrap(),
    });
    let esc_ledger_req = json!({
        "entries": esc_entries,
        "extra_keys_hex": [pubkey_hex(&w.asic_dev_sk.public())],
        "queries": [{"case_id": "CASE-ESC-002", "at": "2025-06-06T00:00:00Z"}]
    });
    let fault_unargued_deviation = json!({
        "entries": esc_entries_unargued,
        "extra_keys_hex": [pubkey_hex(&w.asic_dev_sk.public())],
        "queries": [{"case_id": "CASE-ESC-002", "at": "2025-06-03T00:00:00Z"}]
    });

    // Scenario 3: Rito E3 challenge inside dispute window + Level 1 silence escalate + Level 2 upheld.
    let mut chal_entries = entries.clone();
    let chal = ChallengeRecord {
        schema: "osg.challenge/1".into(),
        case_id: "CASE-L5-001".into(),
        grounds: "factual_dispute".into(),
        evidence_digest: Some(format!("sha256:{}", sha256_hex(b"dispute-brief"))),
        challenger: "party".into(),
        sig: SignatureObj { alg: "ed25519".into(), key_id: String::new(), value: String::new() },
    };
    chal_entries.push(LedgerEntry {
        time: "2026-07-01T18:00:00Z".into(),
        record: sign_obj_without(
            serde_json::to_value(&chal).unwrap(),
            "challenge",
            &["sig"],
            &[&w.party_sk],
        ),
    });
    let rito_challenge_req = json!({
        "entries": chal_entries,
        "extra_keys_hex": [pubkey_hex(&w.asic_dev_sk.public())],
        "queries": [
            {"case_id": "CASE-L5-001", "at": "2026-07-02T00:00:00Z"},
            {"case_id": "CASE-L5-001", "at": "2026-07-07T00:00:00Z"},
            {"case_id": "CASE-L5-001", "at": "2026-07-17T00:00:00Z"}
        ]
    });

    // Scenario 4: AWS Nitro COSE_Sign1 P-384 + live fault injections (zero PCR0, unblown ASIC fuse, Merkle tamper, stale/revoked/conflicting portal facts).
    let root_p384 = P384SigningKey::from_bytes(&[0x11u8; 48].into()).unwrap();
    let leaf_p384 = P384SigningKey::from_bytes(&[0x22u8; 48].into()).unwrap();
    let root_der = build_p384_cert(1, "Nitro Test Root", "Nitro Test Root", root_p384.verifying_key(), &root_p384, true);
    let leaf_der = build_p384_cert(2, "Nitro Test Root", "Nitro Enclave Leaf", leaf_p384.verifying_key(), &root_p384, false);
    let pcr0 = [0xAAu8; 48];
    let pcr1 = [0xBBu8; 48];
    let pcr2 = [0xCCu8; 48];
    let nitro_meas = format!("nitro:sha384:{}:{}:{}", hex_encode(&pcr0), hex_encode(&pcr1), hex_encode(&pcr2));
    let nitro_ev = build_nitro_cose_evidence(
        &root_der,
        &leaf_der,
        &leaf_p384,
        eval_ts * 1000,
        [pcr0, pcr1, pcr2],
        Some(out.trace_digest.as_bytes().to_vec()),
        None,
    );
    let nitro_zero_ev = build_nitro_cose_evidence(
        &root_der,
        &leaf_der,
        &leaf_p384,
        eval_ts * 1000,
        [[0u8; 48], pcr1, pcr2],
        Some(out.trace_digest.as_bytes().to_vec()),
        None,
    );
    let mut nitro_pol = w.policy.clone();
    nitro_pol.attestations = vec![AttestationPolicy {
        att_type: TYPE_AWS_NITRO.into(),
        measurements: vec![nitro_meas],
        max_age_seconds: 3600,
        trusted_roots_b64: vec![b64_encode(&root_der)],
    }];
    nitro_pol.allowed_engine_digests = vec![w.engine_wasm_sha256.clone()];
    nitro_pol.allowed_bundle_digests = vec![w.bundle.sha256.clone()];
    let mut nitro_notar = receipt_notar.clone();
    nitro_notar.attestations = vec![AttestationEntry {
        schema: "envelope.attestation/1".into(),
        att_type: TYPE_AWS_NITRO.into(),
        subject: out.trace_digest.clone(),
        binding: "report-data".into(),
        evidence: nitro_ev,
        enclave_sig: None,
    }];
    let nitro_notar_req = json!({
        "notarization": nitro_notar,
        "policy": nitro_pol,
        "keys_hex": [pubkey_hex(&w.asic_dev_sk.public())],
        "inputs_attested": true
    });
    let mut fault_nitro_zero_pcr0_notar = nitro_notar;
    fault_nitro_zero_pcr0_notar.attestations[0].evidence = nitro_zero_ev;
    let fault_nitro_zero_pcr0 = json!({
        "notarization": fault_nitro_zero_pcr0_notar,
        "policy": nitro_pol,
        "keys_hex": [pubkey_hex(&w.asic_dev_sk.public())],
        "inputs_attested": true
    });

    let mut fault_merkle_notar = receipt_notar.clone();
    fault_merkle_notar.anchors[0].inclusion_proof[0] = "00".repeat(32);
    let fault_merkle_tamper = json!({
        "notarization": fault_merkle_notar,
        "policy": w.policy,
        "keys_hex": [pubkey_hex(&w.asic_dev_sk.public())],
        "inputs_attested": true
    });

    let stale_facts = w.standard_facts("2026-07-01T09:00:00Z");
    let fault_stale_portal = json!({
        "charter": w.charter,
        "bundle": bundle_json,
        "engine_wasm_sha256": w.engine_wasm_sha256,
        "portals": [w.portal],
        "policies": [w.policy],
        "facts": stale_facts,
        "extra_keys_hex": [pubkey_hex(&w.asic_dev_sk.public())],
        "subject_id": "ent:acme",
        "as_of_date": "2026-07-01",
        "evaluated_at": eval_at,
        "outcome_field": "required_bond_crd"
    });

    let mut rev_rec = FactRevocation {
        schema: "osg.fact-revocation/1".into(),
        portal_id: "utopia.registry".into(),
        publisher_id: "UTOPIA-REG".into(),
        fact_id: facts[1].fact_id.clone(),
        revoked_at: "2026-07-01T11:45:00Z".into(),
        reason: "Registry license tag retracted".into(),
        sig_set: vec![],
    };
    let rev_rec_id = rev_rec.compute_id().unwrap();
    rev_rec.sig_set = vec![SignatureObj::sign(&w.portal_pub_sk, "osg", DOMAIN_SIG, &rev_rec_id)];
    let fault_revoked_portal = json!({
        "charter": w.charter,
        "bundle": bundle_json,
        "engine_wasm_sha256": w.engine_wasm_sha256,
        "portals": [w.portal],
        "policies": [w.policy],
        "facts": facts,
        "revocations": [rev_rec],
        "extra_keys_hex": [pubkey_hex(&w.asic_dev_sk.public())],
        "subject_id": "ent:acme",
        "as_of_date": "2026-07-01",
        "evaluated_at": eval_at,
        "outcome_field": "required_bond_crd"
    });

    let mut conf_facts = facts.clone();
    conf_facts.push(w.make_fact("ent:acme", "risk_band", json!("high"), "2026-07-01T11:35:00Z", "2024-01-01", None));
    let fault_conflict_portal = json!({
        "charter": w.charter,
        "bundle": bundle_json,
        "engine_wasm_sha256": w.engine_wasm_sha256,
        "portals": [w.portal],
        "policies": [w.policy],
        "facts": conf_facts,
        "extra_keys_hex": [pubkey_hex(&w.asic_dev_sk.public())],
        "subject_id": "ent:acme",
        "as_of_date": "2026-07-01",
        "evaluated_at": eval_at,
        "outcome_field": "required_bond_crd"
    });

    let workbench_pack = json!({
        "pack_format_version": "0.1",
        "scenarios": {
            "auto_l5": {
                "auto_judgment": aj_req,
                "notarization": notar_req,
                "ledger": ledger_req
            },
            "court_escalation": {
                "auto_judgment": esc_aj_req,
                "ledger": esc_ledger_req
            },
            "rito_challenge": {
                "ledger": rito_challenge_req
            },
            "notarization_nitro": {
                "notarization": nitro_notar_req
            }
        },
        "faults": {
            "stale_fact": fault_stale_portal,
            "revoked_fact": fault_revoked_portal,
            "conflicting_fact": fault_conflict_portal,
            "nitro_zero_pcr0": fault_nitro_zero_pcr0,
            "merkle_tamper": fault_merkle_tamper,
            "unargued_deviation": fault_unargued_deviation
        }
    });

    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("utopia_decisions");
    let write_mode = std::env::var("OSG_WRITE_FIXTURES").as_deref() == Ok("1");
    if write_mode {
        fs::create_dir_all(&dir).unwrap();
    }
    for (fname, val) in [
        ("notarization_request.json", notar_req),
        ("portal_facts_request.json", portal_req),
        ("auto_judgment_request.json", aj_req),
        ("ledger_replay_request.json", ledger_req),
        ("schema_samples.json", schema_samples),
        ("workbench_pack.json", workbench_pack),
    ] {
        let p = dir.join(fname);
        let serialized = format!("{}\n", serde_json::to_string_pretty(&val).unwrap());
        if write_mode {
            fs::write(&p, &serialized).unwrap();
        } else {
            let existing = fs::read_to_string(&p)
                .unwrap_or_else(|e| panic!("missing fixture {}: {e}", p.display()));
            assert_eq!(existing.replace("\r\n", "\n"), serialized, "fixture drift in {fname}");
        }
    }
}

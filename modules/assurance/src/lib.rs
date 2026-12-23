// SPDX-License-Identifier: Apache-2.0
//! OSG Module 04: thin assurance, AI weight provenance, and tech notarization adapter
//! composing `envelope`, `envelope-jev`, and `cem-core` directly without duplicating them.

#![deny(
    unsafe_op_in_unsafe_fn,
    clippy::float_arithmetic,
    clippy::float_cmp,
    clippy::float_cmp_const
)]

pub mod models;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

pub use cem_core::{
    evaluate_settlement_trigger as cem_evaluate_settlement, EvalStatus as CemEvalStatus,
    SettlementAction as CemSettlementAction, SettlementTrigger as CemSettlementTrigger,
    SourceClass as CemSourceClass, UnitQuantities as CemUnitQuantities, UnitRecord as CemUnitRecord,
    MANDATORY_LIMITATIONS as CEM_MANDATORY_LIMITATIONS,
};
pub use envelope::attestation::{
    AttestationConfig, AttestationRecord as EnvAttestationRecord, AttestationStatus, Binding,
};
pub use envelope::digest::{hex as hex_encode, sha256 as sha256_bytes, unhex as hex_decode, Domain, Id};
pub use envelope::json::{format_timestamp as format_utc_timestamp, Value as EnvValue};
pub use envelope::keys::{
    b64 as b64_encode, b64_decode_strict, valid_key_id, PublicKey, SecretKey,
    DOMAIN_COSIGNATURE, DOMAIN_ENCLAVE, DOMAIN_SIG,
};
pub use envelope::merkle as env_merkle;
pub use envelope::tlog as env_tlog;
pub use envelope::verify::LIMITATIONS as MANDATORY_LIMITATIONS;
pub use envelope_jev::asic as jev_asic;

use envelope::cosign::Cosignature as EnvCosignature;
use envelope::keys::KeyResolver as EnvKeyResolver;
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub use models::{
    verify_inference_proof, verify_model_manifest, CemComputeEvidence, InferenceProof,
    InferenceProofReport, ModelManifest, ModelManifestReport, StorageLocator,
};

pub const MAX_SAFE_INT: i64 = (1i64 << 53) - 1;
pub const MAX_JSON_DEPTH: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssuranceError(pub String);

impl fmt::Display for AssuranceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for AssuranceError {}

pub fn hex_decode_32(s: &str) -> Option<[u8; 32]> {
    hex_decode(s)?.try_into().ok()
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex_encode(&sha256_bytes(data))
}

pub fn valid_sha256_id(s: &str) -> bool {
    Id::parse(s).is_some()
}

pub fn sig_message(ns: &str, sig_domain: &str, subject_id: &str) -> Vec<u8> {
    let d = Domain::new(ns, 1).expect("valid domain");
    let id = Id::parse(subject_id).expect("valid sha256 id");
    envelope::keys::message(&d, sig_domain, &id)
}

pub fn cosign_subject(sk: &SecretKey, subject_id: &str) -> CosignatureEntry {
    let id = Id::parse(subject_id).expect("valid sha256 id");
    let c = EnvCosignature::create(&id, sk);
    CosignatureEntry {
        schema: "envelope.cosignature/1".into(),
        subject: c.subject.as_str().to_string(),
        key_id: c.key_id,
        value: c.value,
    }
}

pub fn pubkey_hex(pk: &PublicKey) -> String {
    hex_encode(pk.raw())
}

/// Build a C2SP Signed Note checkpoint over an RFC 6962 tree root using `envelope::tlog`.
pub fn build_signed_checkpoint(
    origin: &str,
    size: u64,
    root: &[u8; 32],
    log_sk: &SecretKey,
    witnesses: &[(&str, &SecretKey, u64)],
) -> String {
    let cp = env_tlog::Checkpoint {
        origin: origin.to_string(),
        size,
        root: *root,
    };
    let text = cp.text();
    let log_vk = env_tlog::VKey::new(origin, env_tlog::ALG_ED25519, log_sk.public());
    let log_sig = env_tlog::NoteSig {
        name: origin.to_string(),
        key_id: log_vk.key_id(),
        sig: log_sk.sign_raw(text.as_bytes()).to_vec(),
    };
    let mut note = format!("{text}\n{}", log_sig.line());
    for (wname, wsk, wts) in witnesses {
        let wvk = env_tlog::VKey::new(wname, env_tlog::ALG_COSIGNATURE_V1, wsk.public());
        let mut raw = wts.to_be_bytes().to_vec();
        raw.extend_from_slice(&wsk.sign_raw(&cp.cosignature_message(*wts)));
        let wsig = env_tlog::NoteSig {
            name: (*wname).to_string(),
            key_id: wvk.key_id(),
            sig: raw,
        };
        note.push_str(&wsig.line());
    }
    note
}

/// Verify a single `envelope-log` anchor entry via `envelope::tlog`, returning `(time_bound, witness_count)`.
pub fn verify_tlog_entry(
    entry: &AnchorEntry,
    lp: &LogPolicy,
    subject_id: &str,
) -> Result<(i64, usize), String> {
    if entry.log_type != "envelope-log" || entry.log_id != lp.id {
        return Err("log_type or log_id mismatch".into());
    }
    let log_key = env_tlog::VKey::parse(&lp.log_key).ok_or("invalid policy log_key")?;
    let mut witnesses = Vec::with_capacity(lp.witnesses.len());
    for w in &lp.witnesses {
        witnesses.push(env_tlog::VKey::parse(w).ok_or("invalid policy witness key")?);
    }
    let verified = env_tlog::verify_checkpoint(
        &entry.checkpoint,
        &lp.id,
        &log_key,
        &witnesses,
        lp.witness_threshold,
    )?;
    if verified.checkpoint.size != entry.tree_size {
        return Err("checkpoint tree_size mismatch".into());
    }
    let mut proof = Vec::with_capacity(entry.inclusion_proof.len());
    for h in &entry.inclusion_proof {
        proof.push(hex_decode_32(h).ok_or("invalid hex hash in inclusion_proof")?);
    }
    let leaf = env_tlog::leaf_hash(subject_id.as_bytes());
    if !env_tlog::verify_inclusion(
        &leaf,
        entry.leaf_index,
        entry.tree_size,
        &proof,
        &verified.checkpoint.root,
    ) {
        return Err("RFC 6962 inclusion proof failed".into());
    }
    let tb = verified
        .time_bound(lp.witness_threshold)
        .ok_or("insufficient witness timestamps")?;
    let tb_i64 = i64::try_from(tb).map_err(|_| "timestamp overflow")?;
    Ok((tb_i64, verified.witnesses.len()))
}

/// Verify a single `envelope.attestation/1` entry directly through `envelope` or `envelope-jev`.
pub fn verify_single_attestation(
    entry: &AttestationEntry,
    trusted_roots: &[Vec<u8>],
    expected_asic_mask: Option<&str>,
    eval_ts: i64,
) -> AttestationStatus {
    let env_rec = match to_env_attestation(entry) {
        Ok(r) => r,
        Err(e) => return AttestationStatus::Invalid(e),
    };
    if entry.att_type == jev_asic::ATTESTATION_TYPE {
        let Some(m) = expected_asic_mask else {
            return AttestationStatus::Invalid("missing expected_asic_mask".into());
        };
        let raw_id_str = m.strip_prefix("asic:").unwrap_or(m);
        let Some(mask_id) = Id::parse(raw_id_str) else {
            return AttestationStatus::Invalid("invalid expected_asic_mask".into());
        };
        let cfg = jev_asic::AsicTrustConfig::new(trusted_roots.to_vec());
        return jev_asic::verify_hardwired_asic(&env_rec, &cfg, &mask_id, eval_ts);
    }
    let mut cfg = AttestationConfig::default();
    if !trusted_roots.is_empty() {
        cfg.nitro_roots = trusted_roots.to_vec();
    }
    envelope::attestation::verify(&env_rec, &cfg)
}

/// Parse strict JSON via `envelope::json::parse` (rejects BOM, duplicate keys, floats,
/// `-0`, non-ASCII keys, out-of-range ints) and enforce `MAX_JSON_DEPTH`.
pub fn parse_strict_json(raw: &str) -> Result<Value, AssuranceError> {
    if raw.starts_with('\u{feff}') {
        return Err(AssuranceError("UTF-8 BOM is forbidden".into()));
    }
    let env_v = envelope::json::parse(raw.as_bytes())
        .map_err(|e| AssuranceError(format!("strict JSON error: {e}")))?;
    check_env_depth(&env_v, 0)?;
    env_to_serde(&env_v)
}

fn check_env_depth(v: &EnvValue, depth: usize) -> Result<(), AssuranceError> {
    if depth > MAX_JSON_DEPTH {
        return Err(AssuranceError("JSON nesting exceeds maximum depth".into()));
    }
    match v {
        EnvValue::Arr(xs) => {
            for x in xs {
                check_env_depth(x, depth + 1)?;
            }
        }
        EnvValue::Obj(m) => {
            for x in m.values() {
                check_env_depth(x, depth + 1)?;
            }
        }
        _ => {}
    }
    Ok(())
}

pub fn env_to_serde(v: &EnvValue) -> Result<Value, AssuranceError> {
    match v {
        EnvValue::Null => Ok(Value::Null),
        EnvValue::Bool(b) => Ok(Value::Bool(*b)),
        EnvValue::Int(i) => Ok(Value::Number(serde_json::Number::from(*i))),
        EnvValue::Str(s) => Ok(Value::String(s.clone())),
        EnvValue::Arr(xs) => {
            let mut out = Vec::with_capacity(xs.len());
            for x in xs {
                out.push(env_to_serde(x)?);
            }
            Ok(Value::Array(out))
        }
        EnvValue::Obj(m) => {
            let mut out = serde_json::Map::new();
            for (k, val) in m {
                out.insert(k.clone(), env_to_serde(val)?);
            }
            Ok(Value::Object(out))
        }
    }
}

pub fn serde_to_env(v: &Value) -> Result<EnvValue, AssuranceError> {
    serde_to_env_depth(v, 0)
}

fn serde_to_env_depth(v: &Value, depth: usize) -> Result<EnvValue, AssuranceError> {
    if depth > MAX_JSON_DEPTH {
        return Err(AssuranceError("JSON nesting exceeds maximum depth".into()));
    }
    match v {
        Value::Null => Ok(EnvValue::Null),
        Value::Bool(b) => Ok(EnvValue::Bool(*b)),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                if !(-MAX_SAFE_INT..=MAX_SAFE_INT).contains(&i) {
                    return Err(AssuranceError("integer exceeds 2^53 - 1".into()));
                }
                Ok(EnvValue::Int(i))
            } else if let Some(u) = n.as_u64() {
                if u > MAX_SAFE_INT as u64 {
                    return Err(AssuranceError("integer exceeds 2^53 - 1".into()));
                }
                Ok(EnvValue::Int(u as i64))
            } else {
                Err(AssuranceError("floating-point numbers are forbidden".into()))
            }
        }
        Value::String(s) => Ok(EnvValue::Str(s.clone())),
        Value::Array(arr) => {
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                out.push(serde_to_env_depth(item, depth + 1)?);
            }
            Ok(EnvValue::Arr(out))
        }
        Value::Object(map) => {
            let mut out = BTreeMap::new();
            for (k, val) in map {
                if !k.is_ascii() {
                    return Err(AssuranceError("non-ASCII object key forbidden".into()));
                }
                out.insert(k.clone(), serde_to_env_depth(val, depth + 1)?);
            }
            Ok(EnvValue::Obj(out))
        }
    }
}

/// Canonical JSON bytes emitted directly by `envelope::json::Value::to_canonical`.
pub fn canonical_json(v: &Value) -> Result<Vec<u8>, AssuranceError> {
    Ok(serde_to_env(v)?.to_canonical())
}

/// Parse a whole-second UTC timestamp `YYYY-MM-DDTHH:MM:SSZ` via `envelope::json::parse_timestamp`.
pub fn parse_utc_timestamp(s: &str) -> Result<i64, AssuranceError> {
    envelope::json::parse_timestamp(s)
        .ok_or_else(|| AssuranceError(format!("invalid UTC timestamp: {s}")))
}

/// Domain-separated SHA-256 digest (major=1) emitted directly by `envelope::digest::Domain::digest`.
pub fn domain_digest(ns: &str, kind: &str, v: &Value) -> Result<String, AssuranceError> {
    let domain = Domain::new(ns, 1).map_err(|e| AssuranceError(e.into()))?;
    let env_v = serde_to_env(v)?;
    let id = domain
        .digest(kind, &env_v)
        .map_err(|e| AssuranceError(e.into()))?;
    Ok(id.as_str().to_string())
}

/// Parse an ISO calendar date `YYYY-MM-DD` strictly.
pub fn parse_iso_date(s: &str) -> Result<(i32, u8, u8), AssuranceError> {
    let b = s.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return Err(AssuranceError(format!("invalid ISO date: {s}")));
    }
    let y: i32 = s[0..4]
        .parse()
        .map_err(|_| AssuranceError(format!("invalid year: {s}")))?;
    let m: u8 = s[5..7]
        .parse()
        .map_err(|_| AssuranceError(format!("invalid month: {s}")))?;
    let d: u8 = s[8..10]
        .parse()
        .map_err(|_| AssuranceError(format!("invalid day: {s}")))?;
    let ts = format!("{s}T00:00:00Z");
    if envelope::json::parse_timestamp(&ts).is_none() {
        return Err(AssuranceError(format!("invalid calendar date: {s}")));
    }
    Ok((y, m, d))
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignatureObj {
    pub alg: String,
    pub key_id: String,
    pub value: String,
}

impl SignatureObj {
    pub fn sign(sk: &SecretKey, ns: &str, sig_domain: &str, subject_id: &str) -> Self {
        let domain = Domain::new(ns, 1).expect("valid domain");
        let id = Id::parse(subject_id).expect("valid sha256 id");
        let sig = sk.sign_id(&domain, sig_domain, &id);
        Self {
            alg: "ed25519".into(),
            key_id: sig.key_id,
            value: sig.value,
        }
    }

    pub fn verify(&self, pk: &PublicKey, ns: &str, sig_domain: &str, subject_id: &str) -> bool {
        if self.alg != "ed25519" || !valid_key_id(&self.key_id) {
            return false;
        }
        let Ok(domain) = Domain::new(ns, 1) else {
            return false;
        };
        let Some(id) = Id::parse(subject_id) else {
            return false;
        };
        let env_sig = envelope::keys::SignatureObj {
            key_id: self.key_id.clone(),
            value: self.value.clone(),
        };
        env_sig.verify(pk, &domain, sig_domain, &id)
    }
}

#[derive(Clone, Debug, Default)]
pub struct KeyResolver {
    by_id: BTreeMap<String, PublicKey>,
}

impl KeyResolver {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, pk: PublicKey) {
        self.by_id.insert(pk.key_id(), pk);
    }

    pub fn insert_hex(&mut self, hex: &str) -> Result<String, AssuranceError> {
        let pk = PublicKey::from_hex(hex)
            .ok_or_else(|| AssuranceError(format!("invalid Ed25519 public key: {hex}")))?;
        let kid = pk.key_id();
        self.by_id.insert(kid.clone(), pk);
        Ok(kid)
    }

    pub fn resolve(&self, key_id: &str) -> Option<&PublicKey> {
        self.by_id.get(key_id)
    }

    pub fn get(&self, key_id: &str) -> Option<&PublicKey> {
        self.by_id.get(key_id)
    }

    pub fn contains_key_id(&self, key_id: &str) -> bool {
        self.by_id.contains_key(key_id)
    }
}

impl EnvKeyResolver for KeyResolver {
    fn resolve(&self, key_id: &str) -> Option<PublicKey> {
        self.by_id.get(key_id).cloned()
    }
}

// --- OSG Module 04 policy and notarization DTOs ---

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogPolicy {
    #[serde(rename = "type")]
    pub log_type: String,
    pub id: String,
    pub log_key: String,
    pub witnesses: Vec<String>,
    pub witness_threshold: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttestationPolicy {
    #[serde(rename = "type")]
    pub att_type: String,
    pub measurements: Vec<String>,
    pub max_age_seconds: i64,
    #[serde(default)]
    pub trusted_roots_b64: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CosignerPolicy {
    pub keys: Vec<String>,
    pub threshold: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssurancePolicy {
    pub schema: String,
    pub policy_id: String,
    pub min_level: Option<u8>,
    pub require: Vec<String>,
    pub logs: Vec<LogPolicy>,
    pub log_threshold: usize,
    pub attestations: Vec<AttestationPolicy>,
    pub cosigners: CosignerPolicy,
    #[serde(default)]
    pub allowed_engine_digests: Vec<String>,
    #[serde(default)]
    pub allowed_bundle_digests: Vec<String>,
    #[serde(default)]
    pub allowed_model_digests: Vec<String>,
    #[serde(default)]
    pub accepted_chains: Vec<String>,
    #[serde(default)]
    pub require_cem_hardware_attested: bool,
}

impl AssurancePolicy {
    pub fn digest(&self) -> Result<String, AssuranceError> {
        let v = serde_json::to_value(self).map_err(|e| AssuranceError(e.to_string()))?;
        domain_digest("osg", "assurance-policy", &v)
    }

    pub fn validate(&self) -> Result<(), AssuranceError> {
        if self.schema != "osg.assurance-policy/1" {
            return Err(AssuranceError(
                "assurance policy schema must be osg.assurance-policy/1".into(),
            ));
        }
        if self.policy_id.trim().is_empty()
            || !self
                .policy_id
                .bytes()
                .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'.' | b'-'))
        {
            return Err(AssuranceError("invalid policy_id".into()));
        }
        if let Some(m) = self.min_level {
            if m > 4 {
                return Err(AssuranceError("min_level must be 0..=4".into()));
            }
        }
        let mut seen_req = BTreeSet::new();
        for p in &self.require {
            if !matches!(
                p.as_str(),
                "signed" | "anchored" | "attested" | "inputs_attested" | "cosigned"
            ) || !seen_req.insert(p)
            {
                return Err(AssuranceError(format!(
                    "invalid or duplicate require property: {p}"
                )));
            }
        }
        let mut seen_logs = BTreeSet::new();
        for l in &self.logs {
            if l.log_type != "envelope-log" {
                return Err(AssuranceError(format!("unsupported log type: {}", l.log_type)));
            }
            if !seen_logs.insert((&l.log_type, &l.id)) {
                return Err(AssuranceError(format!("duplicate log policy: {}", l.id)));
            }
            let lk = env_tlog::VKey::parse(&l.log_key)
                .ok_or_else(|| AssuranceError(format!("invalid log_key for {}", l.id)))?;
            if lk.alg != env_tlog::ALG_ED25519 || lk.name != l.id {
                return Err(AssuranceError(format!(
                    "log_key origin or alg mismatch for {}",
                    l.id
                )));
            }
            if l.witness_threshold == 0 || l.witness_threshold > l.witnesses.len() {
                return Err(AssuranceError(format!(
                    "witness_threshold out of range for {}",
                    l.id
                )));
            }
            let mut wkeys = BTreeSet::new();
            for ws in &l.witnesses {
                let wk = env_tlog::VKey::parse(ws)
                    .ok_or_else(|| AssuranceError(format!("invalid witness key in {}", l.id)))?;
                if wk.alg != env_tlog::ALG_COSIGNATURE_V1 || !wkeys.insert(*wk.key.raw()) {
                    return Err(AssuranceError(format!(
                        "invalid or duplicate witness key in {}",
                        l.id
                    )));
                }
            }
        }
        if self.log_threshold > self.logs.len() + self.accepted_chains.len() {
            return Err(AssuranceError(
                "log_threshold exceeds configured logs and chains".into(),
            ));
        }
        let mut seen_att = BTreeSet::new();
        for a in &self.attestations {
            if !matches!(
                a.att_type.as_str(),
                "aws-nitro/1"
                    | "hardwired-asic/1"
                    | "amd-sev-snp/1"
                    | "intel-tdx/1"
                    | "nvidia-gpu/1"
            ) || !seen_att.insert(&a.att_type)
            {
                return Err(AssuranceError(format!(
                    "invalid or duplicate attestation policy: {}",
                    a.att_type
                )));
            }
            if a.measurements.is_empty() || a.max_age_seconds < 1 {
                return Err(AssuranceError(format!(
                    "attestation policy {} requires measurements and max_age_seconds >= 1",
                    a.att_type
                )));
            }
            for root_b64 in &a.trusted_roots_b64 {
                if b64_decode_strict(root_b64).is_none() {
                    return Err(AssuranceError(format!(
                        "invalid base64 trusted root in {}",
                        a.att_type
                    )));
                }
            }
        }
        if self.cosigners.threshold > self.cosigners.keys.len() {
            return Err(AssuranceError(
                "cosigners threshold exceeds cosigner key count".into(),
            ));
        }
        let mut seen_cos = BTreeSet::new();
        for k in &self.cosigners.keys {
            if PublicKey::from_hex(k).is_none() || !seen_cos.insert(k) {
                return Err(AssuranceError(format!(
                    "invalid or duplicate cosigner key: {k}"
                )));
            }
        }
        for d in self
            .allowed_engine_digests
            .iter()
            .chain(self.allowed_bundle_digests.iter())
        {
            if hex_decode_32(d).is_none() {
                return Err(AssuranceError(format!("invalid 64-hex digest allowlist entry: {d}")));
            }
        }
        for m in &self.allowed_model_digests {
            if !valid_sha256_id(m) {
                return Err(AssuranceError(format!("invalid model digest allowlist entry: {m}")));
            }
        }
        Ok(())
    }

    pub fn resolver(&self) -> Result<KeyResolver, AssuranceError> {
        let mut kr = KeyResolver::new();
        for k in &self.cosigners.keys {
            kr.insert_hex(k)?;
        }
        Ok(kr)
    }

    pub fn cosigner_key_ids(&self) -> Result<BTreeSet<String>, AssuranceError> {
        let mut out = BTreeSet::new();
        for k in &self.cosigners.keys {
            let pk = PublicKey::from_hex(k)
                .ok_or_else(|| AssuranceError(format!("invalid cosigner key: {k}")))?;
            out.insert(pk.key_id());
        }
        Ok(out)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InputRef {
    pub fact_id: String,
    pub portal_id: String,
    pub policy_digest: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StackPin {
    #[serde(default)]
    pub engine_wasm_sha256: Option<String>,
    #[serde(default)]
    pub bundle_sha256: Option<String>,
    #[serde(default)]
    pub model_digest: Option<String>,
    #[serde(default)]
    pub input_refs: Vec<InputRef>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnchorEntry {
    pub log_type: String,
    pub log_id: String,
    pub checkpoint: String,
    pub leaf_index: u64,
    pub tree_size: u64,
    pub inclusion_proof: Vec<String>,
}

/// Chain-agnostic blockchain anchor receipt verified via `envelope::merkle`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChainAnchorReceipt {
    pub chain_id: String,
    pub tx_or_block_ref: String,
    pub anchored_root: String,
    pub leaf_index: u64,
    pub tree_size: u64,
    pub inclusion_proof: Vec<String>,
    pub confirmed_at: String,
}

impl ChainAnchorReceipt {
    /// Verify inclusion of `subject_id` in `anchored_root` using `envelope::merkle::proof_top`
    /// and `envelope::merkle::counted_from_top` under `Domain::envelope()`.
    pub fn verify_inclusion_for(&self, subject_id: &str) -> Result<i64, String> {
        if self.chain_id.is_empty() || self.tx_or_block_ref.is_empty() {
            return Err("chain_id and tx_or_block_ref must be non-empty".into());
        }
        let ts = parse_utc_timestamp(&self.confirmed_at).map_err(|e| e.0)?;
        let sid = Id::parse(subject_id).ok_or("invalid subject_id")?;
        let want_root = Id::parse(&self.anchored_root).ok_or("invalid anchored_root")?;
        let mut path = Vec::with_capacity(self.inclusion_proof.len());
        for h in &self.inclusion_proof {
            let b = hex_decode_32(h).ok_or("invalid hex hash in chain inclusion_proof")?;
            path.push(b);
        }
        let proof = env_merkle::Proof {
            index: self.leaf_index,
            count: self.tree_size,
            path,
        };
        let domain = Domain::envelope();
        let top = env_merkle::proof_top(&domain, &sid, &proof)
            .ok_or("malformed chain Merkle inclusion proof")?;
        let computed = env_merkle::counted_from_top(&domain, self.tree_size, &top);
        if computed != want_root {
            return Err("chain anchor counted Merkle root mismatch".into());
        }
        Ok(ts)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttestationEntry {
    pub schema: String,
    #[serde(rename = "type")]
    pub att_type: String,
    pub subject: String,
    pub binding: String,
    pub evidence: String,
    pub enclave_sig: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CosignatureEntry {
    pub schema: String,
    pub subject: String,
    pub key_id: String,
    pub value: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Notarization {
    pub schema: String,
    pub subject_id: String,
    pub subject_kind: String,
    pub notarized_at: String,
    pub signers: Vec<SignatureObj>,
    #[serde(default)]
    pub stack: Option<StackPin>,
    pub anchors: Vec<AnchorEntry>,
    pub attestations: Vec<AttestationEntry>,
    pub cosignatures: Vec<CosignatureEntry>,
    #[serde(default)]
    pub chain_anchors: Vec<ChainAnchorReceipt>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    Pass,
    Fail,
    Skipped,
    Unsupported,
    Unconfirmed,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckResult {
    pub name: String,
    pub status: CheckStatus,
    pub detail: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PropertyState {
    True,
    False,
    NotApplicable,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustProperties {
    pub signed: PropertyState,
    pub anchored: PropertyState,
    pub attested: PropertyState,
    pub inputs_attested: PropertyState,
    pub cosigned: PropertyState,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssuranceReport {
    pub subject_id: String,
    pub subject_kind: String,
    pub valid: bool,
    pub trust_level: Option<u8>,
    pub properties: TrustProperties,
    pub policy_digest: String,
    pub policy_passed: bool,
    pub failures: Vec<String>,
    pub verified_signers: Vec<String>,
    pub confirmed_logs: Vec<String>,
    pub accepted_measurements: Vec<String>,
    pub verified_cosigners: Vec<String>,
    pub checks: Vec<CheckResult>,
    pub limitations: Vec<String>,
}

fn verify_tlog_anchor(
    entry: &AnchorEntry,
    subject_id: &str,
    policy: &AssurancePolicy,
) -> Result<(String, i64), (CheckStatus, String)> {
    if entry.log_type != "envelope-log" {
        return Err((
            CheckStatus::Unsupported,
            format!("unsupported log_type {}", entry.log_type),
        ));
    }
    let Some(lp) = policy
        .logs
        .iter()
        .find(|l| l.log_type == entry.log_type && l.id == entry.log_id)
    else {
        return Err((
            CheckStatus::Unconfirmed,
            format!("log {} is not in policy", entry.log_id),
        ));
    };
    let log_key = env_tlog::VKey::parse(&lp.log_key)
        .ok_or((CheckStatus::Fail, "invalid policy log_key".into()))?;
    let mut witnesses = Vec::with_capacity(lp.witnesses.len());
    for w in &lp.witnesses {
        witnesses.push(
            env_tlog::VKey::parse(w)
                .ok_or((CheckStatus::Fail, "invalid policy witness key".into()))?,
        );
    }
    let verified = env_tlog::verify_checkpoint(
        &entry.checkpoint,
        &lp.id,
        &log_key,
        &witnesses,
        lp.witness_threshold,
    )
    .map_err(|e| (CheckStatus::Fail, e))?;

    if verified.checkpoint.size != entry.tree_size {
        return Err((CheckStatus::Fail, "checkpoint tree_size mismatch".into()));
    }
    let mut proof = Vec::with_capacity(entry.inclusion_proof.len());
    for h in &entry.inclusion_proof {
        proof.push(
            hex_decode_32(h).ok_or((CheckStatus::Fail, "invalid inclusion proof hash".into()))?,
        );
    }
    let leaf = env_tlog::leaf_hash(subject_id.as_bytes());
    if !env_tlog::verify_inclusion(
        &leaf,
        entry.leaf_index,
        entry.tree_size,
        &proof,
        &verified.checkpoint.root,
    ) {
        return Err((CheckStatus::Fail, "RFC 6962 inclusion proof failed".into()));
    }
    let tb_u64 = verified
        .time_bound(lp.witness_threshold)
        .ok_or((CheckStatus::Unconfirmed, "insufficient witness timestamps".into()))?;
    let tb = i64::try_from(tb_u64)
        .map_err(|_| (CheckStatus::Fail, "witness timestamp overflow".into()))?;
    Ok((format!("{}:{}", entry.log_type, entry.log_id), tb))
}

fn to_env_attestation(entry: &AttestationEntry) -> Result<EnvAttestationRecord, String> {
    if entry.schema != "envelope.attestation/1" {
        return Err("attestation schema must be envelope.attestation/1".into());
    }
    let subject = Id::parse(&entry.subject).ok_or("invalid attestation subject")?;
    let binding = match entry.binding.as_str() {
        "report-data" => Binding::ReportData,
        "enclave-key" => Binding::EnclaveKey,
        _ => return Err("binding must be report-data or enclave-key".into()),
    };
    let evidence = b64_decode_strict(&entry.evidence)
        .ok_or("evidence must be canonical base64")?;
    let enclave_sig = match &entry.enclave_sig {
        None => None,
        Some(s) => Some(b64_decode_strict(s).ok_or("enclave_sig must be canonical base64")?),
    };
    match (binding, &enclave_sig) {
        (Binding::EnclaveKey, None) => return Err("enclave-key binding requires enclave_sig".into()),
        (Binding::ReportData, Some(_)) => {
            return Err("report-data binding forbids enclave_sig".into())
        }
        _ => {}
    }
    Ok(EnvAttestationRecord {
        att_type: entry.att_type.clone(),
        subject,
        binding,
        evidence,
        enclave_sig,
    })
}

/// Verify an `osg.notarization/1` record against a pinned `osg.assurance-policy/1` by
/// delegating every cryptographic, tlog, Nitro, ASIC, and cosignature check to `envelope`
/// and `envelope-jev`.
pub fn verify_notarization(
    note: &Notarization,
    policy: &AssurancePolicy,
    extra_keys: &KeyResolver,
    verified_inputs_ok: Option<bool>,
) -> AssuranceReport {
    let limitations: Vec<String> = MANDATORY_LIMITATIONS.iter().map(|s| (*s).into()).collect();
    let policy_digest = policy.digest().unwrap_or_default();
    let mut checks = Vec::new();
    let mut verified_signers = Vec::new();
    let mut confirmed_logs = Vec::new();
    let mut accepted_measurements = Vec::new();
    let mut verified_cosigners = Vec::new();

    if let Err(e) = policy.validate() {
        checks.push(CheckResult {
            name: "policy.valid".into(),
            status: CheckStatus::Fail,
            detail: e.0,
        });
        return fail_report(note, policy_digest, checks, limitations);
    }

    if note.schema != "osg.notarization/1" || !valid_sha256_id(&note.subject_id) {
        checks.push(CheckResult {
            name: "notarization.shape".into(),
            status: CheckStatus::Fail,
            detail: "invalid notarization schema or subject_id".into(),
        });
        return fail_report(note, policy_digest, checks, limitations);
    }
    let Ok(notarized_ts) = parse_utc_timestamp(&note.notarized_at) else {
        checks.push(CheckResult {
            name: "notarization.timestamp".into(),
            status: CheckStatus::Fail,
            detail: "invalid notarized_at UTC timestamp".into(),
        });
        return fail_report(note, policy_digest, checks, limitations);
    };
    if note.signers.is_empty() {
        checks.push(CheckResult {
            name: "signature".into(),
            status: CheckStatus::Fail,
            detail: "notarization requires at least one signer".into(),
        });
        return fail_report(note, policy_digest, checks, limitations);
    }

    let mut seen_signers = BTreeSet::new();
    let mut sig_failed = false;
    for (i, s) in note.signers.iter().enumerate() {
        let name = format!("signature.{i}");
        if !seen_signers.insert(s.key_id.clone()) {
            sig_failed = true;
            checks.push(CheckResult {
                name,
                status: CheckStatus::Fail,
                detail: "duplicate signer key_id".into(),
            });
            continue;
        }
        let Some(pk) = extra_keys.resolve(&s.key_id) else {
            sig_failed = true;
            checks.push(CheckResult {
                name,
                status: CheckStatus::Fail,
                detail: format!("signer key {} is not pinned", s.key_id),
            });
            continue;
        };
        if s.verify(pk, "osg", DOMAIN_SIG, &note.subject_id) {
            verified_signers.push(s.key_id.clone());
            checks.push(CheckResult {
                name,
                status: CheckStatus::Pass,
                detail: "ed25519".into(),
            });
        } else {
            sig_failed = true;
            checks.push(CheckResult {
                name,
                status: CheckStatus::Fail,
                detail: "signature verification failed".into(),
            });
        }
    }
    let signed = !sig_failed && !verified_signers.is_empty();
    if !signed {
        return fail_report(note, policy_digest, checks, limitations);
    }

    // Transparency log anchors via `envelope::tlog`.
    let mut anchor_times = Vec::new();
    let mut distinct_logs = BTreeSet::new();
    for (i, a) in note.anchors.iter().enumerate() {
        let name = format!("anchor.{i}");
        match verify_tlog_anchor(a, &note.subject_id, policy) {
            Ok((log_key, tb)) => {
                anchor_times.push(tb);
                if distinct_logs.insert(log_key.clone()) {
                    confirmed_logs.push(log_key);
                }
                checks.push(CheckResult {
                    name,
                    status: CheckStatus::Pass,
                    detail: format!("time_bound={tb}"),
                });
            }
            Err((status, detail)) => checks.push(CheckResult { name, status, detail }),
        }
    }

    // Chain-agnostic blockchain anchor receipts via `envelope::merkle`.
    for (i, ca) in note.chain_anchors.iter().enumerate() {
        let name = format!("chain_anchor.{i}");
        if !policy.accepted_chains.is_empty() && !policy.accepted_chains.contains(&ca.chain_id) {
            checks.push(CheckResult {
                name,
                status: CheckStatus::Unconfirmed,
                detail: format!("chain {} not in policy accepted_chains", ca.chain_id),
            });
            continue;
        }
        match ca.verify_inclusion_for(&note.subject_id) {
            Ok(tb) => {
                let tag = format!("chain:{}", ca.chain_id);
                anchor_times.push(tb);
                if distinct_logs.insert(tag.clone()) {
                    confirmed_logs.push(tag);
                }
                checks.push(CheckResult {
                    name,
                    status: CheckStatus::Pass,
                    detail: format!("tx={} time_bound={tb}", ca.tx_or_block_ref),
                });
            }
            Err(e) => checks.push(CheckResult {
                name,
                status: CheckStatus::Fail,
                detail: e,
            }),
        }
    }
    let need_logs = policy.log_threshold.max(1);
    let anchored = !distinct_logs.is_empty() && distinct_logs.len() >= need_logs;
    let earliest_anchor = anchor_times.iter().copied().min();

    // Hardware attestations via `envelope::attestation` (AWS Nitro) and `envelope_jev::asic` (ASIC).
    let mut attested = false;
    for (i, att) in note.attestations.iter().enumerate() {
        let name = format!("attestation.{i}");
        if att.subject != note.subject_id {
            checks.push(CheckResult {
                name,
                status: CheckStatus::Fail,
                detail: "attestation subject mismatch".into(),
            });
            continue;
        }
        let env_rec = match to_env_attestation(att) {
            Ok(r) => r,
            Err(e) => {
                checks.push(CheckResult {
                    name,
                    status: CheckStatus::Fail,
                    detail: e,
                });
                continue;
            }
        };
        let pol_entry = policy
            .attestations
            .iter()
            .find(|a| a.att_type == att.att_type);
        let outcome: Option<AttestationStatus> = if att.att_type == jev_asic::ATTESTATION_TYPE {
            let roots: Vec<Vec<u8>> = pol_entry
                .map(|p| {
                    p.trusted_roots_b64
                        .iter()
                        .filter_map(|b| b64_decode_strict(b))
                        .collect()
                })
                .unwrap_or_default();
            let cfg = jev_asic::AsicTrustConfig::new(roots);
            // Match any allowed `asic:sha256:<hex>` or raw `sha256:<hex>` mask digest from policy.
            let mut matched_status = None;
            if let Some(pe) = pol_entry {
                for m in &pe.measurements {
                    let raw_id_str = m.strip_prefix("asic:").unwrap_or(m.as_str());
                    if let Some(mask_id) = Id::parse(raw_id_str) {
                        let st = jev_asic::verify_hardwired_asic(
                            &env_rec,
                            &cfg,
                            &mask_id,
                            notarized_ts,
                        );
                        if matches!(st, AttestationStatus::Verified { .. }) {
                            matched_status = Some((st, m.clone()));
                            break;
                        }
                        if matched_status.is_none() {
                            matched_status = Some((st, m.clone()));
                        }
                    }
                }
            }
            match matched_status {
                Some((AttestationStatus::Verified { time_bound, enclave_key_id, .. }, m_label)) => {
                    Some(AttestationStatus::Verified {
                        measurement: m_label,
                        time_bound,
                        enclave_key_id,
                    })
                }
                Some((other, _)) => Some(other),
                None => None,
            }
        } else {
            let mut cfg = AttestationConfig::default();
            if let Some(pe) = pol_entry {
                if !pe.trusted_roots_b64.is_empty() {
                    cfg.nitro_roots = pe
                        .trusted_roots_b64
                        .iter()
                        .filter_map(|b| b64_decode_strict(b))
                        .collect();
                }
            }
            Some(envelope::attestation::verify(&env_rec, &cfg))
        };

        match outcome {
            Some(AttestationStatus::Verified {
                measurement,
                time_bound,
                enclave_key_id,
            }) => {
                let allowed = pol_entry
                    .map(|p| p.measurements.contains(&measurement))
                    .unwrap_or(false);
                if !allowed {
                    checks.push(CheckResult {
                        name,
                        status: CheckStatus::Unconfirmed,
                        detail: format!("measurement not allowlisted: {measurement}"),
                    });
                    continue;
                }
                let scope_ok = match &enclave_key_id {
                    None => Ok(()),
                    Some(k) if att.att_type == "aws-nitro/1" => {
                        if !verified_signers.contains(k) {
                            Err("enclave key did not sign the subject".to_string())
                        } else {
                            match (earliest_anchor, pol_entry) {
                                (Some(t), Some(p)) if t <= time_bound.saturating_add(p.max_age_seconds) => Ok(()),
                                (Some(_), Some(_)) => Err("subject anchored after max_age_seconds".into()),
                                _ => Err("enclave-key attestation requires a confirmed anchor".into()),
                            }
                        }
                    }
                    Some(_) => {
                        // `hardwired-asic/1` already verified `enclave_sig` over `envelope/v1/enclave-sig`
                        // inside `envelope_jev::asic::verify_hardwired_asic`.
                        Ok(())
                    }
                };
                match scope_ok {
                    Ok(()) => {
                        attested = true;
                        accepted_measurements.push(measurement.clone());
                        checks.push(CheckResult {
                            name,
                            status: CheckStatus::Pass,
                            detail: format!("{measurement} at {time_bound}"),
                        });
                    }
                    Err(e) => checks.push(CheckResult {
                        name,
                        status: CheckStatus::Unconfirmed,
                        detail: e,
                    }),
                }
            }
            Some(AttestationStatus::Unsupported(d)) => checks.push(CheckResult {
                name,
                status: CheckStatus::Unsupported,
                detail: d,
            }),
            Some(AttestationStatus::Invalid(d)) => checks.push(CheckResult {
                name,
                status: CheckStatus::Fail,
                detail: d,
            }),
            None => checks.push(CheckResult {
                name,
                status: CheckStatus::Unconfirmed,
                detail: "no matching attestation policy measurements".into(),
            }),
        }
    }

    // Independent co-signatures via `envelope::cosign::Cosignature`.
    let cosigner_resolver = policy.resolver().unwrap_or_default();
    let cosigner_ids = policy.cosigner_key_ids().unwrap_or_default();
    let mut counted_cosigners = BTreeSet::new();
    for (i, c) in note.cosignatures.iter().enumerate() {
        let name = format!("cosignature.{i}");
        if c.schema != "envelope.cosignature/1" || c.subject != note.subject_id {
            checks.push(CheckResult {
                name,
                status: CheckStatus::Fail,
                detail: "cosignature schema or subject mismatch".into(),
            });
            continue;
        }
        if verified_signers.contains(&c.key_id) {
            checks.push(CheckResult {
                name,
                status: CheckStatus::Fail,
                detail: "cosigner also signed the subject".into(),
            });
            continue;
        }
        if !cosigner_ids.contains(&c.key_id) {
            checks.push(CheckResult {
                name,
                status: CheckStatus::Unconfirmed,
                detail: "cosigner key not pinned in policy".into(),
            });
            continue;
        }
        if counted_cosigners.contains(&c.key_id) {
            checks.push(CheckResult {
                name,
                status: CheckStatus::Fail,
                detail: "duplicate cosigner key_id".into(),
            });
            continue;
        }
        let Some(sid) = Id::parse(&c.subject) else {
            checks.push(CheckResult {
                name,
                status: CheckStatus::Fail,
                detail: "invalid subject id".into(),
            });
            continue;
        };
        let env_cos = EnvCosignature {
            subject: sid,
            key_id: c.key_id.clone(),
            value: c.value.clone(),
        };
        match env_cos.verify(&cosigner_resolver) {
            Ok(()) => {
                counted_cosigners.insert(c.key_id.clone());
                verified_cosigners.push(c.key_id.clone());
                checks.push(CheckResult {
                    name,
                    status: CheckStatus::Pass,
                    detail: "ed25519".into(),
                });
            }
            Err(e) => checks.push(CheckResult {
                name,
                status: CheckStatus::Fail,
                detail: e,
            }),
        }
    }
    let need_cos = policy.cosigners.threshold.max(1);
    let cosigned = !cosigner_ids.is_empty() && counted_cosigners.len() >= need_cos;

    // Runtime stack digest allowlists.
    let mut stack_ok = true;
    if !policy.allowed_engine_digests.is_empty() {
        let got = note
            .stack
            .as_ref()
            .and_then(|s| s.engine_wasm_sha256.as_ref());
        let ok = got
            .map(|d| policy.allowed_engine_digests.contains(d))
            .unwrap_or(false);
        stack_ok &= ok;
        checks.push(CheckResult {
            name: "stack.engine".into(),
            status: if ok { CheckStatus::Pass } else { CheckStatus::Fail },
            detail: if ok { "allowlisted".into() } else { "engine digest missing or not allowlisted".into() },
        });
    }
    if !policy.allowed_bundle_digests.is_empty() {
        let got = note.stack.as_ref().and_then(|s| s.bundle_sha256.as_ref());
        let ok = got
            .map(|d| policy.allowed_bundle_digests.contains(d))
            .unwrap_or(false);
        stack_ok &= ok;
        checks.push(CheckResult {
            name: "stack.bundle".into(),
            status: if ok { CheckStatus::Pass } else { CheckStatus::Fail },
            detail: if ok { "allowlisted".into() } else { "bundle digest missing or not allowlisted".into() },
        });
    }
    if !policy.allowed_model_digests.is_empty() {
        let got = note.stack.as_ref().and_then(|s| s.model_digest.as_ref());
        let ok = got
            .map(|d| policy.allowed_model_digests.contains(d))
            .unwrap_or(false);
        stack_ok &= ok;
        checks.push(CheckResult {
            name: "stack.model".into(),
            status: if ok { CheckStatus::Pass } else { CheckStatus::Fail },
            detail: if ok { "allowlisted".into() } else { "model digest missing or not allowlisted".into() },
        });
    }

    let inputs_state = match verified_inputs_ok {
        Some(true) => PropertyState::True,
        Some(false) => PropertyState::False,
        None => PropertyState::NotApplicable,
    };
    let steps = [
        anchored,
        attested,
        inputs_state == PropertyState::True,
        cosigned,
    ];
    let level = steps.iter().take_while(|b| **b).count() as u8;

    let props = TrustProperties {
        signed: PropertyState::True,
        anchored: if anchored { PropertyState::True } else { PropertyState::False },
        attested: if attested { PropertyState::True } else { PropertyState::False },
        inputs_attested: inputs_state,
        cosigned: if cosigned { PropertyState::True } else { PropertyState::False },
    };

    let has_prop = |name: &str| match name {
        "signed" => props.signed == PropertyState::True,
        "anchored" => props.anchored == PropertyState::True,
        "attested" => props.attested == PropertyState::True,
        "inputs_attested" => props.inputs_attested == PropertyState::True,
        "cosigned" => props.cosigned == PropertyState::True,
        _ => false,
    };
    let level_ok = policy.min_level.map(|m| level >= m).unwrap_or(true);
    let req_ok = policy.require.iter().all(|p| has_prop(p));
    let policy_pass = level_ok && req_ok && stack_ok;
    checks.push(CheckResult {
        name: "policy".into(),
        status: if policy_pass { CheckStatus::Pass } else { CheckStatus::Fail },
        detail: if policy_pass { "pass".into() } else { "policy conditions failed".into() },
    });

    let failures: Vec<String> = checks
        .iter()
        .filter(|c| matches!(c.status, CheckStatus::Fail | CheckStatus::Unconfirmed))
        .map(|c| format!("{}: {}", c.name, c.detail))
        .collect();

    AssuranceReport {
        subject_id: note.subject_id.clone(),
        subject_kind: note.subject_kind.clone(),
        valid: true,
        trust_level: Some(level),
        properties: props,
        policy_digest,
        policy_passed: policy_pass,
        failures,
        verified_signers,
        confirmed_logs,
        accepted_measurements,
        verified_cosigners,
        checks,
        limitations,
    }
}

fn fail_report(
    note: &Notarization,
    policy_digest: String,
    checks: Vec<CheckResult>,
    limitations: Vec<String>,
) -> AssuranceReport {
    let failures: Vec<String> = checks
        .iter()
        .filter(|c| matches!(c.status, CheckStatus::Fail | CheckStatus::Unconfirmed))
        .map(|c| format!("{}: {}", c.name, c.detail))
        .collect();
    AssuranceReport {
        subject_id: note.subject_id.clone(),
        subject_kind: note.subject_kind.clone(),
        valid: false,
        trust_level: None,
        properties: TrustProperties {
            signed: PropertyState::False,
            anchored: PropertyState::False,
            attested: PropertyState::False,
            inputs_attested: PropertyState::NotApplicable,
            cosigned: PropertyState::False,
        },
        policy_digest,
        policy_passed: false,
        failures,
        verified_signers: Vec::new(),
        confirmed_logs: Vec::new(),
        accepted_measurements: Vec::new(),
        verified_cosigners: Vec::new(),
        checks,
        limitations,
    }
}

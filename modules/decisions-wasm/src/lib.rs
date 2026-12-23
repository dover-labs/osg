// SPDX-License-Identifier: Apache-2.0
//! Zero-import WebAssembly C-ABI binding for OSG unison governance.

#![deny(
    unsafe_op_in_unsafe_fn,
    clippy::float_arithmetic,
    clippy::float_cmp,
    clippy::float_cmp_const
)]

use std::cell::RefCell;
use std::collections::BTreeMap;

use osg_assurance::{
    parse_strict_json, parse_utc_timestamp, verify_inference_proof, verify_notarization,
    AssurancePolicy, InferenceProof, KeyResolver, ModelManifest, Notarization,
};
use osg_decisions::{
    evaluate_auto_judgment, AutoJudgmentRequest, BundleDocument, Charter, DecisionLedger,
    LedgerEntry,
};
use osg_governance::{
    aggregate_law_vectors, evaluate_antidrift_and_rift, evaluate_postnorm_policy,
    simulate_amendment_counterfactual, CaseOutcomeSnapshot, CounterfactualRequest, PostNormPolicy,
    RiftEvalRequest,
};
use osg_portals::{verify_portal_facts, FactRevocation, Portal, PortalFact, PortalVerifyRequest};
use serde::{Deserialize, Serialize};

const STATUS_OK: u8 = 0x00;
const STATUS_ERR: u8 = 0x01;

thread_local! {
    static INPUT_BUF: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
    static OUTPUT_BUF: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

#[derive(Serialize)]
struct WasmErr {
    kind: &'static str,
    message: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VerifyNotarizationReq {
    notarization: Notarization,
    policy: AssurancePolicy,
    #[serde(default)]
    keys_hex: Vec<String>,
    #[serde(default)]
    inputs_attested: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VerifyModelProofReq {
    manifest: ModelManifest,
    proof: InferenceProof,
    policy: AssurancePolicy,
    #[serde(default)]
    keys_hex: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VerifyFactsReq {
    portals: Vec<Portal>,
    policies: Vec<AssurancePolicy>,
    required_portals: BTreeMap<String, String>,
    facts: Vec<PortalFact>,
    #[serde(default)]
    revocations: Vec<FactRevocation>,
    #[serde(default)]
    extra_keys_hex: Vec<String>,
    subject_id: String,
    as_of_date: String,
    at: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AutoJudgeReq {
    charter: Charter,
    bundle: BundleDocument,
    engine_wasm_sha256: String,
    portals: Vec<Portal>,
    policies: Vec<AssurancePolicy>,
    facts: Vec<PortalFact>,
    #[serde(default)]
    revocations: Vec<FactRevocation>,
    #[serde(default)]
    extra_keys_hex: Vec<String>,
    subject_id: String,
    as_of_date: String,
    evaluated_at: String,
    outcome_field: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StatusQuery {
    case_id: String,
    at: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReplayLedgerReq {
    entries: Vec<LedgerEntry>,
    #[serde(default)]
    extra_keys_hex: Vec<String>,
    #[serde(default)]
    queries: Vec<StatusQuery>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PostNormReq {
    policy: PostNormPolicy,
    snapshots: Vec<CaseOutcomeSnapshot>,
}

fn resolver_from(keys: &[String]) -> Result<KeyResolver, String> {
    let mut r = KeyResolver::default();
    for k in keys {
        r.insert_hex(k).map_err(|e| e.0)?;
    }
    Ok(r)
}

fn policy_map_from(policies: &[AssurancePolicy]) -> Result<BTreeMap<String, AssurancePolicy>, String> {
    let mut m = BTreeMap::new();
    for p in policies {
        p.validate().map_err(|e| e.0)?;
        let d = p.digest().map_err(|e| e.0)?;
        m.insert(d, p.clone());
    }
    Ok(m)
}

pub fn handle_verify_notarization(raw: &[u8]) -> Result<String, String> {
    let text = core::str::from_utf8(raw).map_err(|e| format!("invalid UTF-8: {e}"))?;
    let val = parse_strict_json(text).map_err(|e| e.0)?;
    let req: VerifyNotarizationReq = serde_json::from_value(val).map_err(|e| format!("request: {e}"))?;
    let resolver = resolver_from(&req.keys_hex)?;
    let report = verify_notarization(
        &req.notarization,
        &req.policy,
        &resolver,
        req.inputs_attested,
    );
    serde_json::to_string(&report).map_err(|e| e.to_string())
}

pub fn handle_verify_model_proof(raw: &[u8]) -> Result<String, String> {
    let text = core::str::from_utf8(raw).map_err(|e| format!("invalid UTF-8: {e}"))?;
    let val = parse_strict_json(text).map_err(|e| e.0)?;
    let req: VerifyModelProofReq = serde_json::from_value(val).map_err(|e| format!("request: {e}"))?;
    let resolver = resolver_from(&req.keys_hex)?;
    let report = verify_inference_proof(&req.proof, &req.manifest, &req.policy, &resolver);
    serde_json::to_string(&report).map_err(|e| e.to_string())
}

pub fn handle_verify_portal_facts(raw: &[u8]) -> Result<String, String> {
    let text = core::str::from_utf8(raw).map_err(|e| format!("invalid UTF-8: {e}"))?;
    let val = parse_strict_json(text).map_err(|e| e.0)?;
    let req: VerifyFactsReq = serde_json::from_value(val).map_err(|e| format!("request: {e}"))?;
    let policies = policy_map_from(&req.policies)?;
    let resolver = resolver_from(&req.extra_keys_hex)?;
    let at_ts = parse_utc_timestamp(&req.at).map_err(|e| e.0)?;
    let snap = verify_portal_facts(&PortalVerifyRequest {
        portals: &req.portals,
        policies_by_digest: &policies,
        required_portals: &req.required_portals,
        facts: &req.facts,
        revocations: &req.revocations,
        extra_keys: &resolver,
        subject_id: &req.subject_id,
        as_of_date: &req.as_of_date,
        at_ts,
    })
    .map_err(|e| e.to_string())?;
    serde_json::to_string(&snap).map_err(|e| e.to_string())
}

pub fn handle_evaluate_auto_judgment(raw: &[u8]) -> Result<String, String> {
    let text = core::str::from_utf8(raw).map_err(|e| format!("invalid UTF-8: {e}"))?;
    let val = parse_strict_json(text).map_err(|e| e.0)?;
    let req: AutoJudgeReq = serde_json::from_value(val).map_err(|e| format!("request: {e}"))?;
    let policies = policy_map_from(&req.policies)?;
    let resolver = resolver_from(&req.extra_keys_hex)?;
    let out = evaluate_auto_judgment(&AutoJudgmentRequest {
        charter: &req.charter,
        bundle: &req.bundle,
        engine_wasm_sha256: &req.engine_wasm_sha256,
        portals: &req.portals,
        policies_by_digest: &policies,
        facts: &req.facts,
        revocations: &req.revocations,
        extra_keys: &resolver,
        subject_id: &req.subject_id,
        as_of_date: &req.as_of_date,
        evaluated_at: &req.evaluated_at,
        outcome_field: &req.outcome_field,
    })?;
    serde_json::to_string(&out).map_err(|e| e.to_string())
}

pub fn handle_replay_decision_ledger(raw: &[u8]) -> Result<String, String> {
    let text = core::str::from_utf8(raw).map_err(|e| format!("invalid UTF-8: {e}"))?;
    let val = parse_strict_json(text).map_err(|e| e.0)?;
    let req: ReplayLedgerReq = serde_json::from_value(val).map_err(|e| format!("request: {e}"))?;
    let resolver = resolver_from(&req.extra_keys_hex)?;
    let mut ledger = DecisionLedger::new();
    let outcomes = ledger.replay(&req.entries, &resolver);
    let mut statuses = Vec::new();
    for q in &req.queries {
        let qt = parse_utc_timestamp(&q.at).map_err(|e| e.0)?;
        statuses.push(ledger.status(&q.case_id, qt)?);
    }
    serde_json::to_string(&serde_json::json!({
        "entries": outcomes,
        "statuses": statuses,
        "global_fault_proofs": ledger.global_fault_proofs(),
    }))
    .map_err(|e| e.to_string())
}

pub fn handle_evaluate_antidrift_rift(raw: &[u8]) -> Result<String, String> {
    let text = core::str::from_utf8(raw).map_err(|e| format!("invalid UTF-8: {e}"))?;
    let val = parse_strict_json(text).map_err(|e| e.0)?;
    let req: RiftEvalRequest = serde_json::from_value(val).map_err(|e| format!("request: {e}"))?;
    let (alert, golden, floor) = evaluate_antidrift_and_rift(&req)?;
    serde_json::to_string(&serde_json::json!({
        "alert": alert,
        "golden": golden,
        "interp_floor": floor,
    }))
    .map_err(|e| e.to_string())
}

pub fn handle_evaluate_postnorm(raw: &[u8]) -> Result<String, String> {
    let text = core::str::from_utf8(raw).map_err(|e| format!("invalid UTF-8: {e}"))?;
    let val = parse_strict_json(text).map_err(|e| e.0)?;
    let req: PostNormReq = serde_json::from_value(val).map_err(|e| format!("request: {e}"))?;
    let vectors = aggregate_law_vectors(&req.snapshots)?;
    let report = evaluate_postnorm_policy(&req.policy, &vectors)?;
    serde_json::to_string(&report).map_err(|e| e.to_string())
}

pub fn handle_simulate_amendment(raw: &[u8]) -> Result<String, String> {
    let text = core::str::from_utf8(raw).map_err(|e| format!("invalid UTF-8: {e}"))?;
    let val = parse_strict_json(text).map_err(|e| e.0)?;
    let req: CounterfactualRequest = serde_json::from_value(val).map_err(|e| format!("request: {e}"))?;
    let delta = simulate_amendment_counterfactual(&req)?;
    serde_json::to_string(&delta).map_err(|e| e.to_string())
}

fn write_result(res: Result<String, String>) -> u64 {
    let payload = match res {
        Ok(json_str) => {
            let mut v = Vec::with_capacity(1 + json_str.len());
            v.push(STATUS_OK);
            v.extend_from_slice(json_str.as_bytes());
            v
        }
        Err(message) => {
            let err_json = serde_json::to_string(&WasmErr {
                kind: "error",
                message,
            })
            .unwrap_or_else(|_| "{\"kind\":\"error\",\"message\":\"serialize failed\"}".into());
            let mut v = Vec::with_capacity(1 + err_json.len());
            v.push(STATUS_ERR);
            v.extend_from_slice(err_json.as_bytes());
            v
        }
    };
    OUTPUT_BUF.with(|cell| {
        let mut buf = cell.borrow_mut();
        buf.clear();
        buf.extend_from_slice(&payload);
        ((buf.as_ptr() as u32 as u64) << 32) | (buf.len() as u32 as u64)
    })
}

fn read_input(ptr: u32, len: u32) -> Result<Vec<u8>, String> {
    INPUT_BUF.with(|cell| {
        let buf = cell.borrow();
        if buf.as_ptr() as u32 != ptr || (len as usize) > buf.len() {
            return Err("invalid input buffer pointer or length".into());
        }
        Ok(buf[..len as usize].to_vec())
    })
}

#[no_mangle]
pub extern "C" fn alloc(len: u32) -> u32 {
    INPUT_BUF.with(|cell| {
        let mut buf = cell.borrow_mut();
        buf.resize(len as usize, 0);
        buf.as_mut_ptr() as u32
    })
}

#[no_mangle]
pub extern "C" fn dealloc(_ptr: u32, _len: u32) {
    INPUT_BUF.with(|cell| cell.borrow_mut().clear());
}

#[no_mangle]
pub extern "C" fn verify_notarization_abi(ptr: u32, len: u32) -> u64 {
    write_result(read_input(ptr, len).and_then(|b| handle_verify_notarization(&b)))
}

#[no_mangle]
pub extern "C" fn verify_model_proof_abi(ptr: u32, len: u32) -> u64 {
    write_result(read_input(ptr, len).and_then(|b| handle_verify_model_proof(&b)))
}

#[no_mangle]
pub extern "C" fn verify_portal_facts_abi(ptr: u32, len: u32) -> u64 {
    write_result(read_input(ptr, len).and_then(|b| handle_verify_portal_facts(&b)))
}

#[no_mangle]
pub extern "C" fn evaluate_auto_judgment_abi(ptr: u32, len: u32) -> u64 {
    write_result(read_input(ptr, len).and_then(|b| handle_evaluate_auto_judgment(&b)))
}

#[no_mangle]
pub extern "C" fn replay_decision_ledger_abi(ptr: u32, len: u32) -> u64 {
    write_result(read_input(ptr, len).and_then(|b| handle_replay_decision_ledger(&b)))
}

#[no_mangle]
pub extern "C" fn evaluate_antidrift_rift_abi(ptr: u32, len: u32) -> u64 {
    write_result(read_input(ptr, len).and_then(|b| handle_evaluate_antidrift_rift(&b)))
}

#[no_mangle]
pub extern "C" fn evaluate_postnorm_abi(ptr: u32, len: u32) -> u64 {
    write_result(read_input(ptr, len).and_then(|b| handle_evaluate_postnorm(&b)))
}

#[no_mangle]
pub extern "C" fn simulate_amendment_abi(ptr: u32, len: u32) -> u64 {
    write_result(read_input(ptr, len).and_then(|b| handle_simulate_amendment(&b)))
}

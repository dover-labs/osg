// SPDX-License-Identifier: Apache-2.0
//! CLI for OSG unison governance: notarization, AI model weight/inference proofs,
//! portals, automatic judgment, court ledgers, anti-drift/anti-rift, and post-normative law vectors.

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::process::ExitCode;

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
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VerifyNotarizationInput {
    notarization: Notarization,
    policy: AssurancePolicy,
    #[serde(default)]
    keys_hex: Vec<String>,
    #[serde(default)]
    inputs_attested: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VerifyModelProofInput {
    manifest: ModelManifest,
    proof: InferenceProof,
    policy: AssurancePolicy,
    #[serde(default)]
    keys_hex: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VerifyFactsInput {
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
struct AutoJudgeInput {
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
struct ReplayLedgerInput {
    entries: Vec<LedgerEntry>,
    #[serde(default)]
    extra_keys_hex: Vec<String>,
    #[serde(default)]
    queries: Vec<StatusQuery>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StatusQuery {
    case_id: String,
    at: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PostNormInput {
    policy: PostNormPolicy,
    snapshots: Vec<CaseOutcomeSnapshot>,
}

fn build_resolver(keys_hex: &[String]) -> Result<KeyResolver, String> {
    let mut r = KeyResolver::default();
    for k in keys_hex {
        r.insert_hex(k).map_err(|e| e.0)?;
    }
    Ok(r)
}

fn index_policies(policies: &[AssurancePolicy]) -> Result<BTreeMap<String, AssurancePolicy>, String> {
    let mut map = BTreeMap::new();
    for p in policies {
        p.validate().map_err(|e| e.0)?;
        let d = p.digest().map_err(|e| e.0)?;
        map.insert(d, p.clone());
    }
    Ok(map)
}

fn run() -> Result<(), String> {
    let args: Vec<String> = env::args().collect();
    if args.len() != 3 {
        return Err(
            "usage: osg-decisions <verify-notarization|verify-model-proof|verify-facts|auto-judge|replay-ledger|evaluate-rift|evaluate-postnorm|simulate-amendment> <input.json>"
                .into(),
        );
    }
    let raw = fs::read_to_string(&args[2]).map_err(|e| format!("read {}: {e}", args[2]))?;
    let strict = parse_strict_json(&raw).map_err(|e| e.0)?;

    let out = match args[1].as_str() {
        "verify-notarization" => {
            let inp: VerifyNotarizationInput =
                serde_json::from_value(strict).map_err(|e| format!("input: {e}"))?;
            let resolver = build_resolver(&inp.keys_hex)?;
            let report = verify_notarization(
                &inp.notarization,
                &inp.policy,
                &resolver,
                inp.inputs_attested,
            );
            serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
        }
        "verify-model-proof" => {
            let inp: VerifyModelProofInput =
                serde_json::from_value(strict).map_err(|e| format!("input: {e}"))?;
            let resolver = build_resolver(&inp.keys_hex)?;
            let rep = verify_inference_proof(&inp.proof, &inp.manifest, &inp.policy, &resolver);
            serde_json::to_string_pretty(&rep).map_err(|e| e.to_string())?
        }
        "verify-facts" => {
            let inp: VerifyFactsInput =
                serde_json::from_value(strict).map_err(|e| format!("input: {e}"))?;
            let policies = index_policies(&inp.policies)?;
            let resolver = build_resolver(&inp.extra_keys_hex)?;
            let at_ts = parse_utc_timestamp(&inp.at).map_err(|e| e.0)?;
            let snap = verify_portal_facts(&PortalVerifyRequest {
                portals: &inp.portals,
                policies_by_digest: &policies,
                required_portals: &inp.required_portals,
                facts: &inp.facts,
                revocations: &inp.revocations,
                extra_keys: &resolver,
                subject_id: &inp.subject_id,
                as_of_date: &inp.as_of_date,
                at_ts,
            })
            .map_err(|e| e.to_string())?;
            serde_json::to_string_pretty(&snap).map_err(|e| e.to_string())?
        }
        "auto-judge" => {
            let inp: AutoJudgeInput =
                serde_json::from_value(strict).map_err(|e| format!("input: {e}"))?;
            let policies = index_policies(&inp.policies)?;
            let resolver = build_resolver(&inp.extra_keys_hex)?;
            let res = evaluate_auto_judgment(&AutoJudgmentRequest {
                charter: &inp.charter,
                bundle: &inp.bundle,
                engine_wasm_sha256: &inp.engine_wasm_sha256,
                portals: &inp.portals,
                policies_by_digest: &policies,
                facts: &inp.facts,
                revocations: &inp.revocations,
                extra_keys: &resolver,
                subject_id: &inp.subject_id,
                as_of_date: &inp.as_of_date,
                evaluated_at: &inp.evaluated_at,
                outcome_field: &inp.outcome_field,
            })?;
            serde_json::to_string_pretty(&res).map_err(|e| e.to_string())?
        }
        "replay-ledger" => {
            let inp: ReplayLedgerInput =
                serde_json::from_value(strict).map_err(|e| format!("input: {e}"))?;
            let resolver = build_resolver(&inp.extra_keys_hex)?;
            let mut ledger = DecisionLedger::new();
            let outcomes = ledger.replay(&inp.entries, &resolver);
            let mut statuses = Vec::new();
            for q in &inp.queries {
                let qt = parse_utc_timestamp(&q.at).map_err(|e| e.0)?;
                statuses.push(ledger.status(&q.case_id, qt)?);
            }
            serde_json::to_string_pretty(&serde_json::json!({
                "entries": outcomes,
                "statuses": statuses,
                "global_fault_proofs": ledger.global_fault_proofs(),
            }))
            .map_err(|e| e.to_string())?
        }
        "evaluate-rift" => {
            let inp: RiftEvalRequest =
                serde_json::from_value(strict).map_err(|e| format!("input: {e}"))?;
            let (alert, golden, floor) = evaluate_antidrift_and_rift(&inp)?;
            serde_json::to_string_pretty(&serde_json::json!({
                "alert": alert,
                "golden": golden,
                "interp_floor": floor,
            }))
            .map_err(|e| e.to_string())?
        }
        "evaluate-postnorm" => {
            let inp: PostNormInput =
                serde_json::from_value(strict).map_err(|e| format!("input: {e}"))?;
            let vectors = aggregate_law_vectors(&inp.snapshots)?;
            let rep = evaluate_postnorm_policy(&inp.policy, &vectors)?;
            serde_json::to_string_pretty(&rep).map_err(|e| e.to_string())?
        }
        "simulate-amendment" => {
            let inp: CounterfactualRequest =
                serde_json::from_value(strict).map_err(|e| format!("input: {e}"))?;
            let delta = simulate_amendment_counterfactual(&inp)?;
            serde_json::to_string_pretty(&delta).map_err(|e| e.to_string())?
        }
        other => return Err(format!("unknown subcommand: {other}")),
    };
    println!("{out}");
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

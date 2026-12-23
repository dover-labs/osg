// SPDX-License-Identifier: Apache-2.0
//! Automatic Judgment Gate: binds Module 01 (`osg-engine`) + Module 03 (`osg-portals`)
//! + Module 04 (`osg-assurance`) and enforces fail-closed escalation on L0/contested/court-flagged forks.

use std::collections::BTreeMap;

use osg_assurance::{
    domain_digest, parse_iso_date, parse_utc_timestamp, sha256_hex, AssurancePolicy, KeyResolver,
    MANDATORY_LIMITATIONS,
};
use osg_engine::Engine;
use osg_portals::{
    verify_portal_facts, FactRevocation, Portal, PortalFact, PortalVerifyRequest,
    VerifiedFieldProvenance,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::model::{Charter, DECISIONS_LIMITATIONS};

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BundleVersionEntry {
    pub name: String,
    pub content: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BundleFiles {
    pub jurisdiction_json: String,
    pub rule_json: String,
    pub constants_jsonl: String,
    pub forks_jsonl: String,
    pub evidence_jsonl: String,
    pub provisions_jsonl: String,
    pub versions: Vec<BundleVersionEntry>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BundleDocument {
    pub bundle_format_version: String,
    pub sha256: String,
    pub files: BundleFiles,
}

impl BundleDocument {
    pub fn compute_sha256(&self) -> String {
        let mut buf = Vec::new();
        let mut feed = |name: &str, content: &str| {
            let norm = content.replace("\r\n", "\n");
            buf.extend_from_slice(name.as_bytes());
            buf.push(0);
            buf.extend_from_slice(norm.as_bytes());
            buf.push(0);
        };
        feed("jurisdiction.json", &self.files.jurisdiction_json);
        feed("rule.json", &self.files.rule_json);
        feed("constants.jsonl", &self.files.constants_jsonl);
        feed("forks.jsonl", &self.files.forks_jsonl);
        feed("evidence.jsonl", &self.files.evidence_jsonl);
        feed("provisions.jsonl", &self.files.provisions_jsonl);
        let mut sorted_versions: Vec<&BundleVersionEntry> = self.files.versions.iter().collect();
        sorted_versions.sort_by(|a, b| a.name.cmp(&b.name));
        for v in sorted_versions {
            let norm = v.content.replace("\r\n", "\n");
            buf.extend_from_slice(b"versions/");
            buf.extend_from_slice(v.name.as_bytes());
            buf.push(0);
            buf.extend_from_slice(norm.as_bytes());
            buf.push(0);
        }
        sha256_hex(&buf)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoJudgmentOutput {
    pub mode: String,
    pub charter_id: String,
    pub rule_id: String,
    pub subject_id: String,
    pub as_of_date: String,
    pub evaluated_at: String,
    pub execution_class: String,
    pub bundle_sha256: String,
    pub engine_wasm_sha256: String,
    pub facts_digest: String,
    pub fact_ids: Vec<String>,
    pub provenance: Vec<VerifiedFieldProvenance>,
    pub working_answer: Option<Value>,
    pub outcome: Option<String>,
    pub trace_digest: String,
    pub escalation_reasons: Vec<String>,
    pub escalation_level: Option<usize>,
    pub dispute_window_ends_at: Option<i64>,
    pub limitations: Vec<String>,
}

fn court_flag_covers_date(flag: &Value, as_of: (i32, u8, u8)) -> bool {
    let Some(interval) = flag.get("interval").and_then(Value::as_object) else {
        return true;
    };
    if let Some(start) = interval.get("start").and_then(Value::as_str) {
        if let Ok(s) = parse_iso_date(start) {
            if as_of < s {
                return false;
            }
        }
    }
    if let Some(end) = interval.get("end").and_then(Value::as_str) {
        if let Ok(e) = parse_iso_date(end) {
            if as_of > e {
                return false;
            }
        }
    }
    true
}

pub struct AutoJudgmentRequest<'a> {
    pub charter: &'a Charter,
    pub bundle: &'a BundleDocument,
    pub engine_wasm_sha256: &'a str,
    pub portals: &'a [Portal],
    pub policies_by_digest: &'a BTreeMap<String, AssurancePolicy>,
    pub facts: &'a [PortalFact],
    pub revocations: &'a [FactRevocation],
    pub extra_keys: &'a KeyResolver,
    pub subject_id: &'a str,
    pub as_of_date: &'a str,
    pub evaluated_at: &'a str,
    pub outcome_field: &'a str,
}

/// Evaluate a Module 01 OSG bundle over Module 03 portal-verified facts and Module 04
/// assurance policies, applying the charter's fail-closed automatic-judgment gate.
pub fn evaluate_auto_judgment(req: &AutoJudgmentRequest<'_>) -> Result<AutoJudgmentOutput, String> {
    let AutoJudgmentRequest {
        charter,
        bundle,
        engine_wasm_sha256,
        portals,
        policies_by_digest,
        facts,
        revocations,
        extra_keys,
        subject_id,
        as_of_date,
        evaluated_at,
        outcome_field,
    } = *req;
    charter.validate_structure()?;
    if !charter.auto_judgment.enabled {
        return Err("charter automatic judgment is disabled".into());
    }
    if bundle.bundle_format_version != "0.1" {
        return Err("unsupported bundle_format_version".into());
    }
    let computed_bundle = bundle.compute_sha256();
    if computed_bundle != bundle.sha256 || bundle.sha256 != charter.bundle_sha256 {
        return Err("bundle_sha256 mismatch against charter pin".into());
    }
    if engine_wasm_sha256 != charter.engine_wasm_sha256 {
        return Err("engine_wasm_sha256 mismatch against charter pin".into());
    }
    let rule_meta: Value =
        serde_json::from_str(&bundle.files.rule_json).map_err(|e| format!("rule_json: {e}"))?;
    if rule_meta.get("id").and_then(Value::as_str) != Some(charter.rule_id.as_str()) {
        return Err("bundle rule.json id does not match charter.rule_id".into());
    }
    let jur_meta: Value = serde_json::from_str(&bundle.files.jurisdiction_json)
        .map_err(|e| format!("jurisdiction_json: {e}"))?;
    if jur_meta.get("id").and_then(Value::as_str) != Some(charter.jurisdiction_id.as_str()) {
        return Err("bundle jurisdiction.json id does not match charter.jurisdiction_id".into());
    }

    let at_ts = parse_utc_timestamp(evaluated_at).map_err(|e| e.0)?;
    let as_of = parse_iso_date(as_of_date).map_err(|e| e.0)?;

    // 1. Module 03 + Module 04: verify portal facts, freshness, revocations, and assurance policies.
    let snapshot = verify_portal_facts(&PortalVerifyRequest {
        portals,
        policies_by_digest,
        required_portals: &charter.required_portals,
        facts,
        revocations,
        extra_keys,
        subject_id,
        as_of_date,
        at_ts,
    })
    .map_err(|e| e.to_string())?;

    // 2. Module 01: evaluate deterministically via osg-engine.
    let version_refs: Vec<&str> = bundle
        .files
        .versions
        .iter()
        .map(|v| v.content.as_str())
        .collect();
    let engine = Engine::from_texts(
        &bundle.files.rule_json,
        &bundle.files.jurisdiction_json,
        &bundle.files.provisions_jsonl,
        &bundle.files.constants_jsonl,
        &bundle.files.forks_jsonl,
        &bundle.files.evidence_jsonl,
        &version_refs,
    )
    .map_err(|e| format!("engine load error: {e}"))?;

    let facts_json = serde_json::to_string(&snapshot.facts)
        .map_err(|e| format!("facts serialize error: {e}"))?;
    let eval_val = engine
        .evaluate_json_str(&facts_json, as_of_date, None)
        .map_err(|e| format!("engine evaluation error: {e}"))?;

    let trace_digest = domain_digest("osg", "eval-receipt", &eval_val).map_err(|e| e.0)?;

    // 3. Apply the fail-closed Automatic Judgment Gate.
    let mut escalation_reasons: Vec<String> = Vec::new();
    let push_reason = |list: &mut Vec<String>, r: &str| {
        if !list.iter().any(|x| x == r) {
            list.push(r.to_string());
        }
    };

    let ghost = eval_val.get("ghost").and_then(Value::as_bool).unwrap_or(true);
    let working_answer_val = eval_val
        .get("working_answer")
        .filter(|w| !w.is_null())
        .cloned();
    if ghost || working_answer_val.is_none() {
        push_reason(&mut escalation_reasons, "ghost_unsupported");
    }

    if let Some(active_forks) = eval_val.get("active_forks").and_then(Value::as_array) {
        for fork in active_forks {
            let support_level = fork
                .get("support_level")
                .and_then(Value::as_u64)
                .unwrap_or(0) as u8;
            let state = fork.get("state").and_then(Value::as_str).unwrap_or("open");
            if support_level < charter.auto_judgment.min_support_level {
                push_reason(&mut escalation_reasons, "insufficient_support_level");
            }
            if charter.auto_judgment.block_on_contested && state == "contested" {
                push_reason(&mut escalation_reasons, "contested_fork");
            }
            if let Some(cf) = fork.get("court").filter(|c| !c.is_null()) {
                if let Some(eff) = cf.get("effect").and_then(Value::as_str) {
                    if charter.auto_judgment.block_on_court_flag.iter().any(|b| b == eff)
                        && court_flag_covers_date(cf, as_of)
                    {
                        push_reason(&mut escalation_reasons, "blocking_court_flag");
                    }
                }
            }
        }
    }

    if let Some(court_flags) = eval_val.get("court_flags").and_then(Value::as_array) {
        for cf in court_flags {
            if let Some(eff) = cf.get("effect").and_then(Value::as_str) {
                if charter.auto_judgment.block_on_court_flag.iter().any(|b| b == eff)
                    && court_flag_covers_date(cf, as_of)
                {
                    push_reason(&mut escalation_reasons, "blocking_court_flag");
                }
            }
        }
    }

    let extracted_outcome = if escalation_reasons.is_empty() {
        let Some(val) = working_answer_val.as_ref().and_then(|w| w.get(outcome_field)) else {
            return Err(format!(
                "outcome_field '{outcome_field}' missing from working_answer"
            ));
        };
        let rendered = match val {
            Value::String(s) => s.clone(),
            Value::Number(n) => n.to_string(),
            Value::Bool(b) => b.to_string(),
            other => other.to_string(),
        };
        if !charter.outcomes.is_valid_outcome(&rendered) {
            return Err(format!(
                "rule output '{rendered}' is outside charter outcome space"
            ));
        }
        Some(rendered)
    } else {
        None
    };

    let (mode, escalation_level, dispute_window_ends_at) = if escalation_reasons.is_empty() {
        (
            "automatic".to_string(),
            None,
            Some(at_ts.saturating_add(charter.auto_judgment.dispute_window_seconds)),
        )
    } else {
        (
            "escalated".to_string(),
            Some(charter.auto_judgment.escalation_level),
            None,
        )
    };

    let fact_ids: Vec<String> = snapshot.provenance.iter().map(|p| p.fact_id.clone()).collect();
    let mut limitations: Vec<String> = MANDATORY_LIMITATIONS.iter().map(|s| (*s).to_string()).collect();
    limitations.extend(DECISIONS_LIMITATIONS.iter().map(|s| (*s).to_string()));

    Ok(AutoJudgmentOutput {
        mode,
        charter_id: charter.charter_id.clone(),
        rule_id: charter.rule_id.clone(),
        subject_id: subject_id.to_string(),
        as_of_date: as_of_date.to_string(),
        evaluated_at: evaluated_at.to_string(),
        execution_class: charter.auto_judgment.execution_class.clone(),
        bundle_sha256: bundle.sha256.clone(),
        engine_wasm_sha256: engine_wasm_sha256.to_string(),
        facts_digest: snapshot.facts_digest,
        fact_ids,
        provenance: snapshot.provenance,
        working_answer: working_answer_val,
        outcome: extracted_outcome,
        trace_digest,
        escalation_reasons,
        escalation_level,
        dispute_window_ends_at,
        limitations,
    })
}

// SPDX-License-Identifier: Apache-2.0
//! Post-normative rules, anonymized law performance vector store (`osg.law-vector/1`),
//! automated legislative review/sunset triggers (`osg.postnorm-policy/1`), and
//! counterfactual RuleDiff (`rp.act/1`) + Module 01 (`osg-engine`) legislative simulator.

use std::collections::BTreeMap;

use osg_assurance::{domain_digest, parse_utc_timestamp, serde_to_env};
use osg_engine::Engine;
use rp::ledger::Ledger as RpLedger;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::drift::ratio_bp;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaseOutcomeSnapshot {
    pub jurisdiction_id: String,
    pub rule_id: String,
    pub provision_address: String,
    #[serde(default)]
    pub fork_id: Option<String>,
    pub epoch_id: String,
    pub epoch_start: String,
    pub epoch_end: String,
    pub ghost_l0: bool,
    pub open_fork: bool,
    pub panel_dispersed: bool,
    pub challenged: bool,
    pub challenge_upheld: bool,
    pub court_deviated: bool,
    pub appeal_reversed: bool,
    pub portal_conflict: bool,
    pub silence_fired: bool,
    pub resolution_seconds: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LawVectorMetrics {
    pub ghost_l0_bp: u64,
    pub open_fork_bp: u64,
    pub panel_dispersion_bp: u64,
    pub challenge_rate_bp: u64,
    pub challenge_upheld_bp: u64,
    pub court_deviation_bp: u64,
    pub appeal_reversal_bp: u64,
    pub portal_conflict_bp: u64,
    pub silence_rate_bp: u64,
    pub median_resolution_seconds: u64,
}

impl LawVectorMetrics {
    /// Weighted integer composite friction score in `[0, 10000]` bp.
    /// Higher score means higher empirical ambiguity, contestation, or institutional friction.
    pub fn friction_bp(&self) -> u64 {
        // Weights sum to 100: ghost(15) + open_fork(15) + dispersion(15) + challenge_upheld(10)
        // + court_deviation(15) + appeal_reversal(10) + portal_conflict(10) + silence(10).
        let weighted: u128 = (self.ghost_l0_bp as u128) * 15
            + (self.open_fork_bp as u128) * 15
            + (self.panel_dispersion_bp as u128) * 15
            + (self.challenge_upheld_bp as u128) * 10
            + (self.court_deviation_bp as u128) * 15
            + (self.appeal_reversal_bp as u128) * 10
            + (self.portal_conflict_bp as u128) * 10
            + (self.silence_rate_bp as u128) * 10;
        (weighted / 100) as u64
    }

    /// Integer L1 distance across all nine basis-point dimensions between two epochs.
    pub fn l1_distance_bp(&self, prev: &Self) -> u64 {
        self.ghost_l0_bp.abs_diff(prev.ghost_l0_bp)
            + self.open_fork_bp.abs_diff(prev.open_fork_bp)
            + self.panel_dispersion_bp.abs_diff(prev.panel_dispersion_bp)
            + self.challenge_rate_bp.abs_diff(prev.challenge_rate_bp)
            + self.challenge_upheld_bp.abs_diff(prev.challenge_upheld_bp)
            + self.court_deviation_bp.abs_diff(prev.court_deviation_bp)
            + self.appeal_reversal_bp.abs_diff(prev.appeal_reversal_bp)
            + self.portal_conflict_bp.abs_diff(prev.portal_conflict_bp)
            + self.silence_rate_bp.abs_diff(prev.silence_rate_bp)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LawVector {
    pub schema: String,
    pub vector_id: String,
    pub jurisdiction_id: String,
    pub rule_id: String,
    pub provision_address: String,
    pub fork_id: Option<String>,
    pub epoch_id: String,
    pub epoch_start: String,
    pub epoch_end: String,
    pub sample_size: u64,
    pub metrics: LawVectorMetrics,
    pub friction_bp: u64,
    pub drift_l1_bp: Option<u64>,
}

/// Aggregate anonymized case snapshots into deterministic `osg.law-vector/1` records,
/// computing integer composite `friction_bp` and epoch-over-epoch L1 drift distance.
pub fn aggregate_law_vectors(
    snapshots: &[CaseOutcomeSnapshot],
) -> Result<Vec<LawVector>, String> {
    type GroupKey = (String, String, String, Option<String>, String);
    let mut grouped: BTreeMap<GroupKey, Vec<&CaseOutcomeSnapshot>> = BTreeMap::new();
    for s in snapshots {
        if parse_utc_timestamp(&s.epoch_start).is_err()
            || parse_utc_timestamp(&s.epoch_end).is_err()
        {
            return Err("invalid epoch_start or epoch_end in snapshot".into());
        }
        let key = (
            s.jurisdiction_id.clone(),
            s.rule_id.clone(),
            s.provision_address.clone(),
            s.fork_id.clone(),
            s.epoch_id.clone(),
        );
        grouped.entry(key).or_default().push(s);
    }

    // Track previous epoch vector per (jurisdiction, rule, provision, fork) ordered by epoch_start.
    type SeriesKey = (String, String, String, Option<String>);
    let mut ordered_groups: Vec<(i64, GroupKey, Vec<&CaseOutcomeSnapshot>)> = Vec::new();
    for (k, items) in grouped {
        let start_ts = parse_utc_timestamp(&items[0].epoch_start).unwrap_or(0);
        ordered_groups.push((start_ts, k, items));
    }
    ordered_groups.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

    let mut prev_by_series: BTreeMap<SeriesKey, LawVectorMetrics> = BTreeMap::new();
    let mut vectors = Vec::with_capacity(ordered_groups.len());

    for (_, (jur, rule, prov, fork, epoch_id), items) in ordered_groups {
        let n = items.len() as u64;
        let ghosts = items.iter().filter(|s| s.ghost_l0).count() as u64;
        let open_forks = items.iter().filter(|s| s.open_fork).count() as u64;
        let dispersed = items.iter().filter(|s| s.panel_dispersed).count() as u64;
        let challenged = items.iter().filter(|s| s.challenged).count() as u64;
        let upheld = items.iter().filter(|s| s.challenge_upheld).count() as u64;
        let deviated = items.iter().filter(|s| s.court_deviated).count() as u64;
        let reversed = items.iter().filter(|s| s.appeal_reversed).count() as u64;
        let conflicts = items.iter().filter(|s| s.portal_conflict).count() as u64;
        let silences = items.iter().filter(|s| s.silence_fired).count() as u64;

        let mut secs: Vec<u64> = items.iter().map(|s| s.resolution_seconds).collect();
        secs.sort_unstable();
        let median_res = if secs.is_empty() {
            0
        } else {
            secs[(secs.len() - 1) / 2]
        };

        let metrics = LawVectorMetrics {
            ghost_l0_bp: ratio_bp(ghosts, n),
            open_fork_bp: ratio_bp(open_forks, n),
            panel_dispersion_bp: ratio_bp(dispersed, n),
            challenge_rate_bp: ratio_bp(challenged, n),
            challenge_upheld_bp: ratio_bp(upheld, challenged.max(1)),
            court_deviation_bp: ratio_bp(deviated, n),
            appeal_reversal_bp: ratio_bp(reversed, n),
            portal_conflict_bp: ratio_bp(conflicts, n),
            silence_rate_bp: ratio_bp(silences, n),
            median_resolution_seconds: median_res,
        };
        let friction_bp = metrics.friction_bp();
        let series_key = (jur.clone(), rule.clone(), prov.clone(), fork.clone());
        let drift_l1_bp = prev_by_series
            .get(&series_key)
            .map(|prev| metrics.l1_distance_bp(prev));
        prev_by_series.insert(series_key, metrics.clone());

        let epoch_start = items[0].epoch_start.clone();
        let epoch_end = items[0].epoch_end.clone();
        let body = json!({
            "schema": "osg.law-vector/1",
            "jurisdiction_id": jur,
            "rule_id": rule,
            "provision_address": prov,
            "fork_id": fork,
            "epoch_id": epoch_id,
            "epoch_start": epoch_start,
            "epoch_end": epoch_end,
            "sample_size": n,
            "metrics": metrics,
            "friction_bp": friction_bp,
            "drift_l1_bp": drift_l1_bp,
        });
        let vector_id = domain_digest("osg", "law-vector", &body).map_err(|e| e.0)?;
        vectors.push(LawVector {
            schema: "osg.law-vector/1".into(),
            vector_id,
            jurisdiction_id: jur,
            rule_id: rule,
            provision_address: prov,
            fork_id: fork,
            epoch_id,
            epoch_start,
            epoch_end,
            sample_size: n,
            metrics,
            friction_bp,
            drift_l1_bp,
        });
    }

    Ok(vectors)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PostNormPolicy {
    pub schema: String,
    pub policy_id: String,
    pub jurisdiction_id: String,
    pub rule_id: String,
    pub min_sample_size: u64,
    pub consecutive_epochs: usize,
    pub max_ghost_l0_bp: u64,
    pub max_open_fork_bp: u64,
    pub max_panel_dispersion_bp: u64,
    pub max_court_deviation_bp: u64,
    pub max_appeal_reversal_bp: u64,
    pub max_friction_bp: u64,
    pub sunset_grace_seconds: u64,
    pub require_counterfactual_sim: bool,
    #[serde(default)]
    pub floor_interp_layer_id: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReviewTrigger {
    pub provision_address: String,
    pub fork_id: Option<String>,
    pub trigger_kind: String,
    pub consecutive_breach_epochs: usize,
    pub latest_friction_bp: u64,
    pub breached_metrics: Vec<String>,
    pub sunset_grace_seconds: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PostNormEvalReport {
    pub policy_id: String,
    pub vectors: Vec<LawVector>,
    pub triggers: Vec<ReviewTrigger>,
}

/// Evaluate declarative post-normative rules over stored `osg.law-vector/1` histories,
/// emitting prioritized review / fork-clarification / sunset triggers only when
/// `sample_size >= min_sample_size` across `consecutive_epochs`.
pub fn evaluate_postnorm_policy(
    policy: &PostNormPolicy,
    vectors: &[LawVector],
) -> Result<PostNormEvalReport, String> {
    if policy.schema != "osg.postnorm-policy/1" {
        return Err("policy schema must be osg.postnorm-policy/1".into());
    }
    if policy.min_sample_size == 0 || policy.consecutive_epochs == 0 {
        return Err("min_sample_size and consecutive_epochs must be >= 1".into());
    }

    type Key = (String, Option<String>);
    let mut series: BTreeMap<Key, Vec<&LawVector>> = BTreeMap::new();
    for v in vectors {
        if v.jurisdiction_id != policy.jurisdiction_id || v.rule_id != policy.rule_id {
            continue;
        }
        series
            .entry((v.provision_address.clone(), v.fork_id.clone()))
            .or_default()
            .push(v);
    }

    let mut triggers = Vec::new();
    for ((prov, fork), mut items) in series {
        items.sort_by(|a, b| a.epoch_start.cmp(&b.epoch_start).then(a.epoch_id.cmp(&b.epoch_id)));
        let mut streak = 0usize;
        let mut latest_breaches = Vec::new();
        let mut latest_friction = 0u64;

        for v in &items {
            if v.sample_size < policy.min_sample_size {
                streak = 0;
                latest_breaches.clear();
                continue;
            }
            let mut b = Vec::new();
            if v.metrics.ghost_l0_bp > policy.max_ghost_l0_bp {
                b.push("ghost_l0_bp".into());
            }
            if v.metrics.open_fork_bp > policy.max_open_fork_bp {
                b.push("open_fork_bp".into());
            }
            if v.metrics.panel_dispersion_bp > policy.max_panel_dispersion_bp {
                b.push("panel_dispersion_bp".into());
            }
            if v.metrics.court_deviation_bp > policy.max_court_deviation_bp {
                b.push("court_deviation_bp".into());
            }
            if v.metrics.appeal_reversal_bp > policy.max_appeal_reversal_bp {
                b.push("appeal_reversal_bp".into());
            }
            if v.friction_bp > policy.max_friction_bp {
                b.push("friction_bp".into());
            }
            if !b.is_empty() {
                streak += 1;
                latest_breaches = b;
                latest_friction = v.friction_bp;
            } else {
                streak = 0;
                latest_breaches.clear();
            }
        }

        if streak >= policy.consecutive_epochs {
            let trigger_kind = if streak >= policy.consecutive_epochs.saturating_add(1)
                && latest_friction > policy.max_friction_bp
            {
                "sunset_draft"
            } else if fork.is_some()
                && latest_breaches
                    .iter()
                    .any(|m| m == "open_fork_bp" || m == "panel_dispersion_bp")
            {
                "clarify_fork"
            } else {
                "mandatory_review"
            }
            .to_string();

            triggers.push(ReviewTrigger {
                provision_address: prov,
                fork_id: fork,
                trigger_kind,
                consecutive_breach_epochs: streak,
                latest_friction_bp: latest_friction,
                breached_metrics: latest_breaches,
                sunset_grace_seconds: policy.sunset_grace_seconds,
            });
        }
    }

    triggers.sort_by(|a, b| {
        b.latest_friction_bp
            .cmp(&a.latest_friction_bp)
            .then_with(|| a.provision_address.cmp(&b.provision_address))
    });

    Ok(PostNormEvalReport {
        policy_id: policy.policy_id.clone(),
        vectors: vectors.to_vec(),
        triggers,
    })
}

// --- Counterfactual RuleDiff + Module 01 Amendment Simulator ---

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleBundleVersion {
    pub name: String,
    pub content: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleBundleFiles {
    pub jurisdiction_json: String,
    pub rule_json: String,
    pub constants_jsonl: String,
    pub forks_jsonl: String,
    pub evidence_jsonl: String,
    pub provisions_jsonl: String,
    pub versions: Vec<RuleBundleVersion>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HistoricalCaseInput {
    pub case_id: String,
    pub as_of_date: String,
    pub facts: Value,
    pub outcome_field: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CounterfactualRequest {
    pub baseline_bundle: RuleBundleFiles,
    pub proposed_bundle: RuleBundleFiles,
    pub historical_cases: Vec<HistoricalCaseInput>,
    #[serde(default)]
    pub rp_network: Option<String>,
    #[serde(default)]
    pub rp_ledger_entries: Vec<RpLedgerEntry>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RpLedgerEntry {
    pub time: String,
    pub record: Value,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CounterfactualDelta {
    pub cases_replayed: u64,
    pub baseline_ghost_bp: u64,
    pub proposed_ghost_bp: u64,
    pub ghost_delta_bp: i64,
    pub baseline_open_fork_bp: u64,
    pub proposed_open_fork_bp: u64,
    pub open_fork_delta_bp: i64,
    pub flipped_cases: u64,
    pub flipped_case_ids: Vec<String>,
    pub rp_checked: bool,
    pub rp_all_accepted: bool,
    pub rp_findings: Vec<String>,
}

fn load_engine(files: &RuleBundleFiles) -> Result<Engine, String> {
    let ver_refs: Vec<&str> = files.versions.iter().map(|v| v.content.as_str()).collect();
    Engine::from_texts(
        &files.rule_json,
        &files.jurisdiction_json,
        &files.provisions_jsonl,
        &files.constants_jsonl,
        &files.forks_jsonl,
        &files.evidence_jsonl,
        &ver_refs,
    )
    .map_err(|e| format!("failed to load Module 01 engine bundle: {e}"))
}

fn eval_outcome_summary(engine: &Engine, case: &HistoricalCaseInput) -> Result<(bool, bool, String), String> {
    let facts_str = serde_json::to_string(&case.facts).map_err(|e| e.to_string())?;
    let v = engine
        .evaluate_json_str(&facts_str, &case.as_of_date, None)
        .map_err(|e| format!("engine eval failed on {}: {e}", case.case_id))?;
    let ghost = v.get("ghost").and_then(Value::as_bool).unwrap_or(true);
    let open_fork = v
        .get("active_forks")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .any(|f| f.get("state").and_then(Value::as_str) != Some("closed"))
        })
        .unwrap_or(false);
    let out = v
        .get("working_answer")
        .and_then(|wa| wa.get(&case.outcome_field))
        .map(|x| x.to_string())
        .unwrap_or_else(|| "null".into());
    Ok((ghost, open_fork, out))
}

/// Replay historical anonymized cases against baseline and proposed Module 01 rule bundles,
/// and optionally validate the accompanying `rp` (`RuleDiff`) genesis/act/interp records via
/// `rp::ledger::Ledger`, returning predicted vector deltas before enactment.
pub fn simulate_amendment_counterfactual(
    req: &CounterfactualRequest,
) -> Result<CounterfactualDelta, String> {
    let base_eng = load_engine(&req.baseline_bundle)?;
    let prop_eng = load_engine(&req.proposed_bundle)?;

    let mut base_ghosts = 0u64;
    let mut prop_ghosts = 0u64;
    let mut base_open = 0u64;
    let mut prop_open = 0u64;
    let mut flipped_case_ids = Vec::new();

    for c in &req.historical_cases {
        let (bg, bo, bout) = eval_outcome_summary(&base_eng, c)?;
        let (pg, po, pout) = eval_outcome_summary(&prop_eng, c)?;
        if bg {
            base_ghosts += 1;
        }
        if pg {
            prop_ghosts += 1;
        }
        if bo {
            base_open += 1;
        }
        if po {
            prop_open += 1;
        }
        if bout != pout {
            flipped_case_ids.push(c.case_id.clone());
        }
    }

    let n = req.historical_cases.len() as u64;
    let baseline_ghost_bp = ratio_bp(base_ghosts, n);
    let proposed_ghost_bp = ratio_bp(prop_ghosts, n);
    let baseline_open_fork_bp = ratio_bp(base_open, n);
    let proposed_open_fork_bp = ratio_bp(prop_open, n);

    let mut rp_checked = false;
    let mut rp_all_accepted = true;
    let mut rp_findings = Vec::new();
    if let Some(net) = &req.rp_network {
        rp_checked = true;
        let mut ledger = RpLedger::new(net);
        for (idx, entry) in req.rp_ledger_entries.iter().enumerate() {
            let t = parse_utc_timestamp(&entry.time)
                .map_err(|_| format!("invalid rp entry time at index {idx}"))?;
            let env_rec = serde_to_env(&entry.record).map_err(|e| e.0)?;
            let outcome = ledger.apply(t, &env_rec);
            if !outcome.accepted {
                rp_all_accepted = false;
                rp_findings.push(format!("rp[{idx}] rejected: {}", outcome.reason));
            }
            if let Some(findings) = outcome.findings {
                for f in findings {
                    rp_findings.push(format!("{}: {}", f.code, f.detail));
                }
            }
        }
    }

    Ok(CounterfactualDelta {
        cases_replayed: n,
        baseline_ghost_bp,
        proposed_ghost_bp,
        ghost_delta_bp: (proposed_ghost_bp as i64) - (baseline_ghost_bp as i64),
        baseline_open_fork_bp,
        proposed_open_fork_bp,
        open_fork_delta_bp: (proposed_open_fork_bp as i64) - (baseline_open_fork_bp as i64),
        flipped_cases: flipped_case_ids.len() as u64,
        flipped_case_ids,
        rp_checked,
        rp_all_accepted,
        rp_findings,
    })
}

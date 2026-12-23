// SPDX-License-Identifier: Apache-2.0
//! Anti-drift (RuleDiff `rp::interp` floor monotonicity + golden benchmark gates)
//! and anti-rift (open-fork persistence, panel dispersion, court override, portal
//! schism, and ghost-rate monitoring) in pure checked integer basis points.

use std::collections::BTreeMap;

use osg_assurance::{
    domain_digest, parse_utc_timestamp, serde_to_env, PublicKey,
};
use rp::interp::{GateThresholds, InterpState};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GoldenCase {
    pub case_id: String,
    pub baseline_outcome: String,
    pub candidate_outcome: String,
    pub floor_protected: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoldenEvalResult {
    pub total_cases: u64,
    pub flipped_cases: u64,
    pub floor_protected_flips: u64,
    pub golden_flip_rate_bp: u64,
    pub passed: bool,
    pub flipped_case_ids: Vec<String>,
}

/// Evaluate a deterministic golden regression suite against candidate model/rule outputs.
/// Any flip of a `floor_protected` case OR `golden_flip_rate_bp > max_flip_rate_bp` fails closed.
pub fn evaluate_golden_suite(cases: &[GoldenCase], max_flip_rate_bp: u64) -> GoldenEvalResult {
    let total_cases = cases.len() as u64;
    let mut flipped_cases = 0u64;
    let mut floor_protected_flips = 0u64;
    let mut flipped_case_ids = Vec::new();
    for c in cases {
        if c.baseline_outcome != c.candidate_outcome {
            flipped_cases += 1;
            flipped_case_ids.push(c.case_id.clone());
            if c.floor_protected {
                floor_protected_flips += 1;
            }
        }
    }
    let golden_flip_rate_bp = ratio_bp(flipped_cases, total_cases);
    let passed = floor_protected_flips == 0 && golden_flip_rate_bp <= max_flip_rate_bp;
    GoldenEvalResult {
        total_cases,
        flipped_cases,
        floor_protected_flips,
        golden_flip_rate_bp,
        passed,
        flipped_case_ids,
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InterpFloorReport {
    pub layer_id: String,
    pub seq: u64,
    pub base_floor: [u8; 3],
    pub effective: [u8; 3],
    pub floor_preserved: bool,
    pub expired_to_floor: bool,
    pub rejected_diffs: Vec<String>,
}

/// Verify an `rp.interp-layer/1` plus ordered `rp.interp-diff/1` overlays using RuleDiff's
/// authoritative `rp::interp::InterpState`. Guarantees monotonic floor preservation and
/// fail-closed expiry to `base_floor`.
pub fn verify_interp_floor(
    network: &str,
    layer_record: &Value,
    diff_records: &[Value],
    issuer_keys_hex: &[String],
    regulator_keys_hex: &[String],
    at_ts: &str,
) -> Result<InterpFloorReport, String> {
    let now_epoch = parse_utc_timestamp(at_ts).map_err(|e| e.0)?;
    let to_map = |hexes: &[String]| -> Result<BTreeMap<String, PublicKey>, String> {
        let mut m = BTreeMap::new();
        for h in hexes {
            let pk = PublicKey::from_hex(h)
                .ok_or_else(|| format!("invalid Ed25519 key in interp floor check: {h}"))?;
            m.insert(pk.key_id(), pk);
        }
        Ok(m)
    };
    let issuers = to_map(issuer_keys_hex)?;
    let regulators = to_map(regulator_keys_hex)?;

    let env_layer = serde_to_env(layer_record).map_err(|e| e.0)?;
    let mut state = InterpState::from_signed_layer(&env_layer, network, &issuers)?;
    let mut rejected_diffs = Vec::new();
    for (idx, d) in diff_records.iter().enumerate() {
        let env_d = serde_to_env(d).map_err(|e| e.0)?;
        if let Err(e) = state.apply_diff(&env_d, &regulators) {
            rejected_diffs.push(format!("diff[{idx}]: {e}"));
        }
    }
    let eff: GateThresholds = state.effective_thresholds(now_epoch);
    let base = state.layer.base_floor;
    let expired_to_floor = state.expires_at.map(|exp| now_epoch > exp).unwrap_or(false);
    let floor_preserved = eff.respects_floor(&base) && rejected_diffs.is_empty();

    Ok(InterpFloorReport {
        layer_id: state.layer.layer_id.clone(),
        seq: state.seq,
        base_floor: [
            base.tier_a_min_margin_q8,
            base.tier_b_min_margin_q8,
            base.min_confidence_q8,
        ],
        effective: [
            eff.tier_a_min_margin_q8,
            eff.tier_b_min_margin_q8,
            eff.min_confidence_q8,
        ],
        floor_preserved,
        expired_to_floor,
        rejected_diffs,
    })
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RiftTelemetrySample {
    pub case_id: String,
    pub ghost_l0: bool,
    pub open_fork: bool,
    pub open_fork_age_seconds: u64,
    pub panel_dispersed: bool,
    pub authority_deviated: bool,
    pub portal_conflict: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RiftThresholds {
    pub max_open_fork_persistence_bp: u64,
    pub max_open_fork_age_seconds: u64,
    pub max_panel_dispersion_bp: u64,
    pub max_authority_deviation_bp: u64,
    pub max_portal_schism_bp: u64,
    pub max_ghost_rate_bp: u64,
    pub max_golden_flip_rate_bp: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RiftIndicators {
    pub open_fork_persistence_bp: u64,
    pub max_open_fork_age_seconds: u64,
    pub panel_dispersion_bp: u64,
    pub authority_deviation_bp: u64,
    pub portal_schism_bp: u64,
    pub ghost_rate_bp: u64,
    pub golden_flip_rate_bp: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RiftAlert {
    pub schema: String,
    pub alert_id: String,
    pub jurisdiction_id: String,
    pub rule_id: String,
    pub epoch_start: String,
    pub epoch_end: String,
    pub indicators: RiftIndicators,
    pub breached_thresholds: Vec<String>,
    pub floor_preserved: bool,
    pub drift_blocked: bool,
    pub recommended_action: String,
    pub emitted_at: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RiftEvalRequest {
    pub jurisdiction_id: String,
    pub rule_id: String,
    pub epoch_start: String,
    pub epoch_end: String,
    pub emitted_at: String,
    pub samples: Vec<RiftTelemetrySample>,
    pub golden_cases: Vec<GoldenCase>,
    pub thresholds: RiftThresholds,
    #[serde(default)]
    pub interp_network: Option<String>,
    #[serde(default)]
    pub interp_layer: Option<Value>,
    #[serde(default)]
    pub interp_diffs: Vec<Value>,
    #[serde(default)]
    pub interp_issuer_keys: Vec<String>,
    #[serde(default)]
    pub interp_regulator_keys: Vec<String>,
}

/// Evaluate anti-drift (RuleDiff floor monotonicity + golden suite) and anti-rift
/// (live schism indicators) in one deterministic call, emitting `osg.rift-alert/1`.
pub fn evaluate_antidrift_and_rift(
    req: &RiftEvalRequest,
) -> Result<(RiftAlert, GoldenEvalResult, Option<InterpFloorReport>), String> {
    let start_ts = parse_utc_timestamp(&req.epoch_start).map_err(|e| e.0)?;
    let end_ts = parse_utc_timestamp(&req.epoch_end).map_err(|e| e.0)?;
    let _emit_ts = parse_utc_timestamp(&req.emitted_at).map_err(|e| e.0)?;
    if end_ts < start_ts {
        return Err("epoch_end cannot precede epoch_start".into());
    }

    let floor_report = if let Some(layer) = &req.interp_layer {
        let net = req
            .interp_network
            .as_deref()
            .ok_or("interp_network required when interp_layer is supplied")?;
        Some(verify_interp_floor(
            net,
            layer,
            &req.interp_diffs,
            &req.interp_issuer_keys,
            &req.interp_regulator_keys,
            &req.emitted_at,
        )?)
    } else {
        None
    };

    let golden = evaluate_golden_suite(&req.golden_cases, req.thresholds.max_golden_flip_rate_bp);

    let n = req.samples.len() as u64;
    let open_forks = req.samples.iter().filter(|s| s.open_fork).count() as u64;
    let max_age = req
        .samples
        .iter()
        .filter(|s| s.open_fork)
        .map(|s| s.open_fork_age_seconds)
        .max()
        .unwrap_or(0);
    let dispersed = req.samples.iter().filter(|s| s.panel_dispersed).count() as u64;
    let deviated = req.samples.iter().filter(|s| s.authority_deviated).count() as u64;
    let conflicts = req.samples.iter().filter(|s| s.portal_conflict).count() as u64;
    let ghosts = req.samples.iter().filter(|s| s.ghost_l0).count() as u64;

    let indicators = RiftIndicators {
        open_fork_persistence_bp: ratio_bp(open_forks, n),
        max_open_fork_age_seconds: max_age,
        panel_dispersion_bp: ratio_bp(dispersed, n),
        authority_deviation_bp: ratio_bp(deviated, n),
        portal_schism_bp: ratio_bp(conflicts, n),
        ghost_rate_bp: ratio_bp(ghosts, n),
        golden_flip_rate_bp: golden.golden_flip_rate_bp,
    };

    let mut breached: Vec<String> = Vec::new();
    let t = &req.thresholds;
    if indicators.open_fork_persistence_bp > t.max_open_fork_persistence_bp {
        breached.push("open_fork_persistence_bp".into());
    }
    if indicators.max_open_fork_age_seconds > t.max_open_fork_age_seconds {
        breached.push("max_open_fork_age_seconds".into());
    }
    if indicators.panel_dispersion_bp > t.max_panel_dispersion_bp {
        breached.push("panel_dispersion_bp".into());
    }
    if indicators.authority_deviation_bp > t.max_authority_deviation_bp {
        breached.push("authority_deviation_bp".into());
    }
    if indicators.portal_schism_bp > t.max_portal_schism_bp {
        breached.push("portal_schism_bp".into());
    }
    if indicators.ghost_rate_bp > t.max_ghost_rate_bp {
        breached.push("ghost_rate_bp".into());
    }
    if golden.floor_protected_flips > 0 {
        breached.push("floor_protected_golden_flip".into());
    }
    if indicators.golden_flip_rate_bp > t.max_golden_flip_rate_bp {
        breached.push("golden_flip_rate_bp".into());
    }

    let floor_preserved = floor_report
        .as_ref()
        .map(|f| f.floor_preserved)
        .unwrap_or(true);
    if !floor_preserved {
        breached.push("interp_floor_violation".into());
    }

    let drift_blocked = !floor_preserved || !golden.passed;
    let recommended_action = if drift_blocked {
        "block_promotion"
    } else if breached.iter().any(|b| {
        matches!(
            b.as_str(),
            "open_fork_persistence_bp"
                | "max_open_fork_age_seconds"
                | "authority_deviation_bp"
                | "ghost_rate_bp"
        )
    }) {
        "rulediff_amendment"
    } else if !breached.is_empty() {
        "reconcile_via_rito"
    } else {
        "none"
    }
    .to_string();

    let body = json!({
        "schema": "osg.rift-alert/1",
        "jurisdiction_id": req.jurisdiction_id,
        "rule_id": req.rule_id,
        "epoch_start": req.epoch_start,
        "epoch_end": req.epoch_end,
        "indicators": indicators,
        "breached_thresholds": breached,
        "floor_preserved": floor_preserved,
        "drift_blocked": drift_blocked,
        "recommended_action": recommended_action,
        "emitted_at": req.emitted_at,
    });
    let alert_id = domain_digest("osg", "rift-alert", &body).map_err(|e| e.0)?;

    let alert = RiftAlert {
        schema: "osg.rift-alert/1".into(),
        alert_id,
        jurisdiction_id: req.jurisdiction_id.clone(),
        rule_id: req.rule_id.clone(),
        epoch_start: req.epoch_start.clone(),
        epoch_end: req.epoch_end.clone(),
        indicators,
        breached_thresholds: breached,
        floor_preserved,
        drift_blocked,
        recommended_action,
        emitted_at: req.emitted_at.clone(),
    };
    Ok((alert, golden, floor_report))
}

pub(crate) fn ratio_bp(num: u64, den: u64) -> u64 {
    if den == 0 {
        return 0;
    }
    ((num as u128).saturating_mul(10_000) / (den as u128)) as u64
}

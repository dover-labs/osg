// SPDX-License-Identifier: Apache-2.0
//! Anti-corruption, structural separation of powers, Rito `VSet` diversity draws,
//! commit-reveal sealed voting, and currency-agnostic fault proofs with an
//! honest-minority shield.

use std::collections::{BTreeMap, BTreeSet};

use envelope::digest::Id;
use osg_assurance::{
    domain_digest, env_tlog, format_utc_timestamp, hex_decode_32, PublicKey, SignatureObj,
};
use rito::modules::{draw as rito_draw, seed as rito_seed, Member as RitoMember, VSet as RitoVSet};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::model::{
    GenesisRecord, JudgmentPanelConfig, ModelRunItem, OperatorSpec, SeparationPolicy,
};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PanelCommitRecord {
    pub schema: String,
    pub case_id: String,
    pub level: usize,
    pub operator_id: String,
    pub commit_digest: String,
    pub sig: SignatureObj,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RewardClaim {
    pub beneficiary: String,
    pub share_bp: u64,
    pub bond_sink_ref: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FaultProof {
    pub schema: String,
    pub proof_id: String,
    pub fault_kind: String,
    pub actor_id: String,
    pub case_id: Option<String>,
    pub level: Option<usize>,
    pub evidence_digests: Vec<String>,
    pub slash_eligible: bool,
    pub honest_minority_shielded: bool,
    #[serde(default)]
    pub reward_claim: Option<RewardClaim>,
    pub detected_at: String,
}

/// Deterministic salted commitment digest for commit-reveal sealed judicial panels.
pub fn compute_panel_commit_digest(
    case_id: &str,
    level: usize,
    operator_id: &str,
    salt: &str,
    runs: &[ModelRunItem],
) -> Result<String, String> {
    if salt.len() < 32 || !salt.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err("commit-reveal salt must be 32..=128 lowercase hex".into());
    }
    let payload = json!({
        "case_id": case_id,
        "level": level,
        "operator_id": operator_id,
        "salt": salt,
        "runs": runs,
    });
    domain_digest("osg", "panel-commit", &payload).map_err(|e| e.0)
}

/// Construct a deterministic, content-addressed `osg.fault-proof/1` record.
#[allow(clippy::too_many_arguments)]
pub fn build_fault_proof(
    fault_kind: &str,
    actor_id: &str,
    case_id: Option<String>,
    level: Option<usize>,
    evidence_digests: Vec<String>,
    slash_eligible: bool,
    reward_claim: Option<RewardClaim>,
    detected_at_ts: i64,
) -> Result<FaultProof, String> {
    if !matches!(
        fault_kind,
        "equivocation"
            | "non_reveal"
            | "liveness_omission"
            | "weight_mismatch"
            | "portal_contradiction"
            | "frivolous_challenge"
    ) {
        return Err(format!("invalid fault_kind: {fault_kind}"));
    }
    if evidence_digests.is_empty() {
        return Err("fault proof requires at least one evidence_digest".into());
    }
    let detected_at = format_utc_timestamp(detected_at_ts);
    let body = json!({
        "schema": "osg.fault-proof/1",
        "fault_kind": fault_kind,
        "actor_id": actor_id,
        "case_id": case_id,
        "level": level,
        "evidence_digests": evidence_digests,
        "slash_eligible": slash_eligible,
        "honest_minority_shielded": true,
        "reward_claim": reward_claim,
        "detected_at": detected_at,
    });
    let proof_id = domain_digest("osg", "fault-proof", &body).map_err(|e| e.0)?;
    Ok(FaultProof {
        schema: "osg.fault-proof/1".into(),
        proof_id,
        fault_kind: fault_kind.into(),
        actor_id: actor_id.into(),
        case_id,
        level,
        evidence_digests,
        slash_eligible,
        honest_minority_shielded: true,
        reward_claim,
        detected_at,
    })
}

/// Enforce hard separation of powers across all Ed25519 keys in genesis when any charter
/// enables `separation_policy.enforce_disjoint_roles == true`:
/// no key may simultaneously occupy more than one of:
/// `authority`, `registrar`, `operator`, `portal_publisher`, `cosigner`, `tlog_witness`, `beacon`.
pub fn enforce_genesis_separation(rec: &GenesisRecord) -> Result<(), String> {
    let any_strict = rec.charters.iter().any(|c| {
        c.separation_policy
            .as_ref()
            .map(|s| s.enforce_disjoint_roles)
            .unwrap_or(false)
    });
    if !any_strict {
        return Ok(());
    }

    let mut role_by_key: BTreeMap<String, &'static str> = BTreeMap::new();
    let mut claim_kid = |kid: String, role: &'static str| -> Result<(), String> {
        if let Some(prev) = role_by_key.insert(kid.clone(), role) {
            if prev != role {
                return Err(format!(
                    "separation-of-powers violation: key {kid} holds both {prev} and {role}"
                ));
            }
        }
        Ok(())
    };
    {
        let mut claim = |hex_key: &str, role: &'static str| -> Result<(), String> {
            let pk = PublicKey::from_hex(hex_key)
                .ok_or_else(|| format!("invalid Ed25519 key in {role}: {hex_key}"))?;
            claim_kid(pk.key_id(), role)
        };

        claim(&rec.beacon.public_key, "beacon")?;
        for a in &rec.authorities {
            for k in &a.keys {
                claim(k, "authority")?;
            }
        }
        for r in &rec.registrars {
            for k in &r.keys {
                claim(k, "registrar")?;
            }
        }
        for o in &rec.operators {
            for k in &o.keys {
                claim(k, "operator")?;
            }
        }
        for p in &rec.portals {
            for pub_spec in &p.publishers {
                for k in &pub_spec.keys {
                    claim(k, "portal_publisher")?;
                }
            }
        }
        for pol in &rec.assurance_policies {
            for k in &pol.cosigners.keys {
                claim(k, "cosigner")?;
            }
        }
    }
    for pol in &rec.assurance_policies {
        for log in &pol.logs {
            for ws in &log.witnesses {
                if let Some(vk) = env_tlog::VKey::parse(ws) {
                    claim_kid(vk.key.key_id(), "tlog_witness")?;
                }
            }
        }
    }
    Ok(())
}

/// Validate model-family diversity caps on a judgment panel so no single model vendor can
/// monopolize panel votes.
pub fn validate_model_family_diversity(jp: &JudgmentPanelConfig) -> Result<(), String> {
    if jp.min_model_families.is_none() && jp.max_share_per_model_family_bp.is_none() {
        return Ok(());
    }
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for m in &jp.models {
        let fam = m
            .model_family
            .as_deref()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| format!("model {} requires model_family for diversity policy", m.id))?;
        *counts.entry(fam).or_insert(0) += 1;
    }
    if let Some(min_f) = jp.min_model_families {
        if counts.len() < min_f {
            return Err(format!(
                "model family diversity failed: {} distinct families < min_model_families {}",
                counts.len(),
                min_f
            ));
        }
    }
    if let Some(max_bp) = jp.max_share_per_model_family_bp {
        let total = jp.models.len() as u128;
        for (fam, c) in counts {
            let share_bp = (c as u128 * 10_000) / total;
            if share_bp > max_bp as u128 {
                return Err(format!(
                    "model family {fam} share {share_bp} bp exceeds cap {max_bp} bp"
                ));
            }
        }
    }
    Ok(())
}

/// Draw a judicial panel using `rito::modules::draw` and `rito::modules::seed`, enforcing
/// Rito validator-set diversity caps (`max_share_per_group_bp`, `min_groups`, `min_vendors`,
/// `min_sites`) when `separation_policy` is configured.
pub fn draw_diverse_panel(
    operators: &BTreeMap<String, (OperatorSpec, Vec<PublicKey>)>,
    case_id: &str,
    level: usize,
    beacon_hex: &str,
    panel_size: usize,
    sep: Option<&SeparationPolicy>,
) -> Result<Vec<String>, String> {
    let beacon = hex_decode_32(beacon_hex).ok_or("invalid 32-byte hex beacon")?;
    let purpose = format!("level:{level}");
    let sd = rito_seed("rito/v1/committee", case_id, &purpose, &beacon);

    let eligible: Vec<RitoMember> = operators
        .values()
        .map(|(spec, _)| RitoMember {
            operator: spec.id.clone(),
            group: spec
                .group
                .clone()
                .unwrap_or_else(|| format!("grp-{}", spec.id)),
            vendor: spec
                .vendor
                .clone()
                .unwrap_or_else(|| format!("vnd-{}", spec.id)),
            site: spec
                .site
                .clone()
                .unwrap_or_else(|| format!("site-{}", spec.id)),
            since: 0,
        })
        .collect();

    let (max_share_bp, min_groups, min_vendors, min_sites) = match sep {
        Some(s) => (
            s.max_share_per_group_bp as i64,
            s.min_groups,
            s.min_vendors,
            s.min_sites,
        ),
        None => (10_000, 1, 1, 1),
    };

    let dummy_id = Id::from_hash([0u8; 32]);
    let vset = RitoVSet {
        id: dummy_id.clone(),
        admission: dummy_id.clone(),
        removal: dummy_id,
        recheck_seconds: 1,
        max_share_per_group_bp: max_share_bp,
        min_groups,
        min_vendors,
        min_sites,
    };

    let (selected, _) = rito_draw(&eligible, &sd, panel_size, &vset)?;
    let mut ids = Vec::with_capacity(selected.len());
    let mut seen = BTreeSet::new();
    for m in selected {
        if seen.insert(m.operator.clone()) {
            ids.push(m.operator);
        }
    }
    Ok(ids)
}

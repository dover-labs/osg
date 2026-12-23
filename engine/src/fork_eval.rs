use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value as JsonValue;

use crate::data::{
    ClosureRecord, EvidenceRecord, ForkRecord, JurisdictionData, ProvisionRecord,
};
use crate::error::EngineError;
use crate::types::Date;

#[derive(Debug, Clone)]
pub struct EvaluatedForkState {
    pub id: String,
    pub support_level: u8,
    pub default_branch: Option<String>,
    pub state: String,
    pub closure: Option<ClosureRecord>,
    pub closure_is_proposal: bool,
    pub court: Option<JsonValue>,
    pub provisions: Vec<String>,
    pub evidence_active: Vec<String>,
    pub owner_reviewed: bool,
    pub canons: Vec<String>,
    pub branches: Vec<String>,
}

impl EvaluatedForkState {
    fn from_fork(
        fork: &ForkRecord,
        support_level: u8,
        default_branch: Option<String>,
        state: String,
        closure: Option<(ClosureRecord, bool)>,
        evidence_active: Vec<String>,
        owner_reviewed: bool,
    ) -> Self {
        let (closure, closure_is_proposal) = match closure {
            Some((c, p)) => (Some(c), p),
            None => (None, false),
        };
        Self {
            id: fork.id.clone(),
            support_level,
            default_branch,
            state,
            closure,
            closure_is_proposal,
            court: fork.court.clone(),
            provisions: fork.provisions.clone(),
            evidence_active,
            owner_reviewed,
            canons: fork.canons.clone().unwrap_or_default(),
            branches: fork.branches.iter().map(|b| b.id.clone()).collect(),
        }
    }
}

fn is_closing_authority(
    closure: &ClosureRecord,
    fork_provisions: &[String],
    jurisdiction: &JurisdictionData,
) -> bool {
    if closure.scope != "everyone"
        || (closure.operation != "resolve" && closure.operation != "prune")
    {
        return false;
    }
    let target_acts: BTreeSet<&str> = fork_provisions
        .iter()
        .map(|p| p.split(':').next().unwrap_or(p.as_str()))
        .collect();
    jurisdiction
        .all_authorities()
        .iter()
        .filter(|auth| auth.id == closure.author)
        .any(|auth| {
            auth.can_close_acts
                .iter()
                .any(|act| target_acts.contains(act.as_str()))
        })
}

fn resolve_closure(
    fork: &ForkRecord,
    jurisdiction: &JurisdictionData,
    eval_iso: &str,
    proposal_acts: &BTreeSet<String>,
) -> Option<(ClosureRecord, bool)> {
    let is_reopened = fork
        .reopened
        .as_ref()
        .and_then(|r| r.valid_from.as_deref())
        .is_some_and(|vf| vf <= eval_iso);
    let closure = fork.closure.as_ref()?;
    if is_reopened
        || closure.scope == "one party"
        || closure.scope == "one_party"
        || !is_closing_authority(closure, &fork.provisions, jurisdiction)
    {
        return None;
    }
    let c_act = closure.act.split(':').next().unwrap_or(closure.act.as_str());
    if closure.valid_from.as_str() <= eval_iso {
        Some((closure.clone(), false))
    } else if proposal_acts.contains(c_act) {
        Some((closure.clone(), true))
    } else {
        None
    }
}

fn provision_exists_on_date(
    aid: &str,
    eval_iso: &str,
    provisions_by_id: &BTreeMap<String, Vec<ProvisionRecord>>,
    proposal_acts: &BTreeSet<String>,
) -> bool {
    provisions_by_id.get(aid).is_some_and(|vers| {
        vers.iter().any(|v| {
            proposal_acts.contains(&v.address.act)
                || proposal_acts.iter().any(|pa| v.version.contains(pa.as_str()))
                || v.valid_from.as_str() <= eval_iso
        })
    })
}

fn latest_amendment_on_or_before(
    aid: &str,
    eval_iso: &str,
    provisions_by_id: &BTreeMap<String, Vec<ProvisionRecord>>,
    proposal_acts: &BTreeSet<String>,
) -> Option<String> {
    provisions_by_id
        .get(aid)?
        .iter()
        .filter(|v| v.version != "v1_original" && v.version != "consolidated_in_force")
        .filter(|v| {
            v.valid_from.as_str() <= eval_iso
                || proposal_acts.iter().any(|pa| v.version.contains(pa.as_str()))
        })
        .map(|v| v.valid_from.clone())
        .max()
}

fn evidence_matches_fork(ev: &EvidenceRecord, fork_id: &str, subject: &str) -> bool {
    let matches_id = ev
        .supports
        .as_ref()
        .is_some_and(|s| s.fork_id.as_deref() == Some(fork_id));
    let in_scope = ev
        .in_scope_subjects
        .as_ref()
        .is_none_or(|list| list.iter().any(|s| s == subject));
    matches_id && in_scope
}

pub fn evaluate_fork_on_date(
    fork_rec: &ForkRecord,
    evidence_records: &[EvidenceRecord],
    provisions_by_id: &BTreeMap<String, Vec<ProvisionRecord>>,
    jurisdiction: &JurisdictionData,
    eval_date: Date,
    proposal_acts: &BTreeSet<String>,
    subject: &str,
) -> Result<EvaluatedForkState, EngineError> {
    let eval_iso = eval_date.to_iso();
    let reviewed_default = fork_rec.owner_reviewed.unwrap_or(true);
    let active_closure = resolve_closure(fork_rec, jurisdiction, &eval_iso, proposal_acts);

    if let Some(subjects_map) = &fork_rec.subjects {
        let subj = subjects_map.get(subject).ok_or_else(|| {
            EngineError::Evaluation(format!(
                "subject '{subject}' missing from fork '{}'",
                fork_rec.id
            ))
        })?;
        if subj.state == "deferred" {
            return Err(EngineError::Evaluation(format!(
                "fork '{}' is deferred to '{:?}' for subject '{subject}'",
                fork_rec.id, subj.see_fork
            )));
        }

        let active_ids: Vec<String> = evidence_records
            .iter()
            .filter(|ev| !ev.stale && evidence_matches_fork(ev, &fork_rec.id, subject))
            .map(|ev| ev.id.clone())
            .collect();

        if active_closure.is_none() && fork_rec.closure.is_some() {
            if let Some(pre) = &subj.pre_closure {
                return Ok(EvaluatedForkState::from_fork(
                    fork_rec,
                    pre.level,
                    pre.working_branch.clone(),
                    pre.state.clone(),
                    None,
                    active_ids,
                    pre.owner_reviewed.unwrap_or(reviewed_default),
                ));
            }
        }

        let level = subj.level.ok_or_else(|| {
            EngineError::InvalidData(format!(
                "missing support level on fork '{}' for subject '{subject}'",
                fork_rec.id
            ))
        })?;
        return Ok(EvaluatedForkState::from_fork(
            fork_rec,
            level,
            subj.working_branch.clone(),
            subj.state.clone(),
            active_closure,
            active_ids,
            reviewed_default,
        ));
    }

    if let Some((closure, is_prop)) = active_closure {
        let target = closure
            .target_branch
            .clone()
            .or_else(|| fork_rec.default_branch.clone());
        return Ok(EvaluatedForkState::from_fork(
            fork_rec,
            5,
            target,
            "closed".into(),
            Some((closure, is_prop)),
            Vec::new(),
            reviewed_default,
        ));
    }

    let active_ev: Vec<&EvidenceRecord> = evidence_records
        .iter()
        .filter(|ev| evidence_matches_fork(ev, &fork_rec.id, subject))
        .filter(|ev| {
            ev.reads
                .iter()
                .all(|aid| provision_exists_on_date(aid, &eval_iso, provisions_by_id, proposal_acts))
        })
        .filter(|ev| {
            !ev.stale
                && !ev.reads.iter().any(|aid| {
                    latest_amendment_on_or_before(aid, &eval_iso, provisions_by_id, proposal_acts)
                        .is_some_and(|amend| ev.date < amend)
                })
        })
        .collect();

    let (mut auth_states, mut auth_implies, mut priv_branches) =
        (BTreeSet::new(), BTreeSet::new(), BTreeSet::new());
    for ev in &active_ev {
        let Some(branch) = ev.supports.as_ref().and_then(|s| s.branch.as_ref()) else {
            continue;
        };
        if ev.publisher_type == "authority" {
            if ev.mode == "states" {
                auth_states.insert(branch.clone());
            } else {
                auth_implies.insert(branch.clone());
            }
        } else {
            priv_branches.insert(branch.clone());
        }
    }

    let mut tiers: Vec<(u8, BTreeSet<String>)> = Vec::new();
    if !auth_states.is_empty() {
        tiers.push((4, auth_states));
    }
    if !auth_implies.is_empty() {
        tiers.push((3, auth_implies));
    }
    if !priv_branches.is_empty() {
        let lvl = if priv_branches.len() == 1 { 2 } else { 1 };
        tiers.push((lvl, priv_branches));
    }

    let Some((top_level, top_branches)) = tiers.first() else {
        return Ok(EvaluatedForkState::from_fork(
            fork_rec,
            0,
            None,
            "open".into(),
            None,
            Vec::new(),
            reviewed_default,
        ));
    };

    let ranks: BTreeMap<&str, i128> = fork_rec
        .branches
        .iter()
        .map(|b| (b.id.as_str(), b.obligation_rank.or(b.obligation_rank_fallback).unwrap_or(0)))
        .collect();
    let default_branch = top_branches
        .iter()
        .max_by(|a, b| {
            ranks
                .get(a.as_str())
                .copied()
                .unwrap_or(0)
                .cmp(&ranks.get(b.as_str()).copied().unwrap_or(0))
                .then_with(|| a.cmp(b))
        })
        .cloned();
    let contested = top_branches.len() > 1
        || tiers
            .get(1)
            .is_some_and(|(_, next)| next.iter().any(|b| Some(b) != default_branch.as_ref()));

    Ok(EvaluatedForkState::from_fork(
        fork_rec,
        *top_level,
        default_branch,
        if contested { "contested" } else { "open" }.into(),
        None,
        active_ev.iter().map(|e| e.id.clone()).collect(),
        reviewed_default,
    ))
}

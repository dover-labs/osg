// SPDX-License-Identifier: Apache-2.0
//! OSG Module 02 data models matching `spec/schema/{charter,decision_case,panel_run,decision,appeal,court_order}.schema.json`.

use std::collections::{BTreeMap, BTreeSet};

use osg_assurance::{valid_sha256_id, AssurancePolicy, Notarization, PublicKey, SignatureObj};
use osg_portals::Portal;
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const DECISIONS_LIMITATIONS: [&str; 3] = [
    "Automatic judgment proves that a pinned rule ran deterministically over portal-verified facts under a pinned assurance policy. It does not prove facts outside the portal stream.",
    "An aggregate of attested panel runs is a reference, not the law. A court or authority may depart from it, and every departure stays visible.",
    "Finality means the dispute or appeal window closed under the charter rules. It is not a finding that the outcome is just.",
];

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum OutcomeSpace {
    Categorical { categorical: Vec<String> },
    Numeric { numeric_unit: String },
}

impl OutcomeSpace {
    pub fn is_valid_outcome(&self, value: &str) -> bool {
        match self {
            Self::Categorical { categorical } => categorical.iter().any(|o| o == value),
            Self::Numeric { .. } => crate::ledger::parse_scaled_decimal(value).is_some(),
        }
    }

    pub fn is_numeric(&self) -> bool {
        matches!(self, Self::Numeric { .. })
    }

    pub fn outcomes_equal(&self, a: &str, b: &str) -> bool {
        if self.is_numeric() {
            match (
                crate::ledger::parse_scaled_decimal(a),
                crate::ledger::parse_scaled_decimal(b),
            ) {
                (Some(va), Some(vb)) => va == vb,
                _ => a == b,
            }
        } else {
            a == b
        }
    }
}

pub fn parse_nonneg_i128(s: &str) -> Option<i128> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if s.len() > 1 && s.starts_with('0') {
        return None;
    }
    s.parse::<i128>().ok()
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AutoJudgmentConfig {
    pub enabled: bool,
    pub execution_class: String,
    pub min_support_level: u8,
    pub block_on_contested: bool,
    pub block_on_court_flag: Vec<String>,
    pub dispute_window_seconds: i64,
    pub escalation_level: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum SilenceRule {
    Keyword(String),
    Outcome { outcome: String },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PinnedModel {
    pub id: String,
    pub digest: String,
    #[serde(default)]
    pub model_family: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SeparationPolicy {
    pub enforce_disjoint_roles: bool,
    pub max_share_per_group_bp: u64,
    pub min_groups: usize,
    pub min_vendors: usize,
    pub min_sites: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JudgmentPanelConfig {
    pub models: Vec<PinnedModel>,
    pub panel_size: usize,
    pub quorum: usize,
    pub run_within_seconds: i64,
    #[serde(default)]
    pub commit_reveal_required: bool,
    #[serde(default)]
    pub commit_within_seconds: Option<i64>,
    #[serde(default)]
    pub max_share_per_model_family_bp: Option<u64>,
    #[serde(default)]
    pub min_model_families: Option<usize>,
    pub aggregation: String,
    #[serde(default)]
    pub tolerance_bp: Option<u64>,
    pub require_run_attestation: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CharterLevel {
    pub level: usize,
    pub authority_id: String,
    pub role: String,
    pub decide_within_seconds: i64,
    pub on_silence: SilenceRule,
    #[serde(default)]
    pub appeal_within_seconds: Option<i64>,
    pub can_emit_court_flag: bool,
    pub can_close_fork: bool,
    #[serde(default)]
    pub judgment_panel: Option<JudgmentPanelConfig>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Charter {
    pub schema: String,
    pub charter_id: String,
    pub jurisdiction_id: String,
    pub rule_id: String,
    pub bundle_sha256: String,
    pub engine_wasm_sha256: String,
    pub required_portals: BTreeMap<String, String>,
    pub assurance_policy_digest: String,
    pub outcomes: OutcomeSpace,
    pub auto_judgment: AutoJudgmentConfig,
    pub levels: Vec<CharterLevel>,
    #[serde(default)]
    pub separation_policy: Option<SeparationPolicy>,
}

impl Charter {
    pub fn validate_structure(&self) -> Result<(), String> {
        self.validate_with_operators(None)
    }

    pub fn validate(&self, operator_count: usize) -> Result<(), String> {
        self.validate_with_operators(Some(operator_count))
    }

    fn validate_with_operators(&self, operator_count: Option<usize>) -> Result<(), String> {
        if self.schema != "osg.charter/1" {
            return Err("charter schema must be osg.charter/1".into());
        }
        if self.required_portals.is_empty() {
            return Err("charter required_portals must not be empty".into());
        }
        if !valid_sha256_id(&self.assurance_policy_digest) {
            return Err("invalid charter assurance_policy_digest".into());
        }
        if let OutcomeSpace::Categorical { categorical } = &self.outcomes {
            if categorical.len() < 2 {
                return Err("categorical outcomes require at least 2 values".into());
            }
            let mut seen = BTreeSet::new();
            for o in categorical {
                if matches!(o.as_str(), "escalate" | "upheld" | "split") || !seen.insert(o) {
                    return Err(format!("invalid or duplicate categorical outcome: {o}"));
                }
            }
        }
        if !matches!(
            self.auto_judgment.execution_class.as_str(),
            "E0" | "E1" | "E2" | "E3" | "E4"
        ) {
            return Err("invalid auto_judgment execution_class".into());
        }
        if self.auto_judgment.min_support_level > 5 {
            return Err("min_support_level must be 0..=5".into());
        }
        if matches!(self.auto_judgment.execution_class.as_str(), "E2" | "E3" | "E4")
            && self.auto_judgment.dispute_window_seconds < 1
        {
            return Err("E2/E3/E4 automatic judgment requires dispute_window_seconds >= 1".into());
        }
        if self.auto_judgment.dispute_window_seconds < 0 {
            return Err("dispute_window_seconds cannot be negative".into());
        }
        if self.levels.is_empty()
            || self.auto_judgment.escalation_level == 0
            || self.auto_judgment.escalation_level > self.levels.len()
        {
            return Err("invalid charter levels or escalation_level".into());
        }

        let mut seen_auths = BTreeSet::new();
        let last = self.levels.len();
        for (idx, lvl) in self.levels.iter().enumerate() {
            let expected_level = idx + 1;
            if lvl.level != expected_level {
                return Err(format!(
                    "charter levels must be contiguous 1..=N (got {} at {expected_level})",
                    lvl.level
                ));
            }
            if !seen_auths.insert(&lvl.authority_id) {
                return Err(format!("duplicate authority_id {} in charter", lvl.authority_id));
            }
            if !matches!(
                lvl.role.as_str(),
                "agency" | "tribunal" | "court" | "supreme_court"
            ) {
                return Err(format!("invalid role {}", lvl.role));
            }
            if lvl.decide_within_seconds < 1 {
                return Err("decide_within_seconds must be >= 1".into());
            }
            if expected_level < last {
                if lvl.appeal_within_seconds.unwrap_or(0) < 1 {
                    return Err("non-final level requires appeal_within_seconds >= 1".into());
                }
            } else if lvl.appeal_within_seconds.is_some() {
                return Err("final level must omit appeal_within_seconds".into());
            }
            match &lvl.on_silence {
                SilenceRule::Keyword(k) if k == "escalate" => {
                    if expected_level == last {
                        return Err("final level cannot set on_silence to escalate".into());
                    }
                }
                SilenceRule::Keyword(k) if k == "upheld" => {
                    if expected_level == 1 {
                        return Err("level 1 cannot set on_silence to upheld".into());
                    }
                }
                SilenceRule::Outcome { outcome } => {
                    if !self.outcomes.is_valid_outcome(outcome) {
                        return Err(format!("invalid on_silence outcome: {outcome}"));
                    }
                }
                SilenceRule::Keyword(other) => {
                    return Err(format!("invalid on_silence keyword: {other}"));
                }
            }
            if let Some(jp) = &lvl.judgment_panel {
                if jp.models.is_empty() {
                    return Err("judgment_panel models cannot be empty".into());
                }
                let mut mids = BTreeSet::new();
                for m in &jp.models {
                    if !mids.insert(&m.id) || !valid_sha256_id(&m.digest) {
                        return Err(format!("invalid or duplicate model {}", m.id));
                    }
                }
                if jp.panel_size == 0
                    || operator_count
                        .map(|n| jp.panel_size > n)
                        .unwrap_or(false)
                {
                    return Err("panel_size must be 1..=operator_count".into());
                }
                if jp.quorum == 0 || jp.quorum > jp.panel_size {
                    return Err("quorum must be 1..=panel_size".into());
                }
                if jp.run_within_seconds < 1 || jp.run_within_seconds >= lvl.decide_within_seconds {
                    return Err("run_within_seconds must be >= 1 and < decide_within_seconds".into());
                }
                if jp.commit_reveal_required {
                    let cw = jp.commit_within_seconds.unwrap_or(0);
                    if cw < 1 || cw >= jp.run_within_seconds {
                        return Err("commit_within_seconds must be >= 1 and < run_within_seconds when commit_reveal_required".into());
                    }
                }
                crate::integrity::validate_model_family_diversity(jp)?;
                match jp.aggregation.as_str() {
                    "median" => {
                        if !self.outcomes.is_numeric() {
                            return Err("median aggregation requires numeric outcomes".into());
                        }
                    }
                    "majority" | "unanimous" => {
                        if self.outcomes.is_numeric() || jp.tolerance_bp.is_some() {
                            return Err("majority/unanimous requires categorical outcomes and no tolerance_bp".into());
                        }
                    }
                    other => return Err(format!("invalid aggregation: {other}")),
                }
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthoritySpec {
    pub id: String,
    pub keys: Vec<String>,
    pub threshold: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperatorSpec {
    pub id: String,
    pub keys: Vec<String>,
    #[serde(default)]
    pub group: Option<String>,
    #[serde(default)]
    pub vendor: Option<String>,
    #[serde(default)]
    pub site: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BeaconSpec {
    pub scheme: String,
    pub public_key: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GenesisRecord {
    pub schema: String,
    pub network: String,
    pub created_at: String,
    pub authorities: Vec<AuthoritySpec>,
    pub registrars: Vec<AuthoritySpec>,
    pub operators: Vec<OperatorSpec>,
    pub beacon: BeaconSpec,
    pub portals: Vec<Portal>,
    pub assurance_policies: Vec<AssurancePolicy>,
    pub charters: Vec<Charter>,
    pub rekey_delay_seconds: i64,
    pub sig_set: Vec<SignatureObj>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PartyRecord {
    pub schema: String,
    pub network: String,
    pub party_id: String,
    pub key: String,
    pub registrar: String,
    pub sig_set: Vec<SignatureObj>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AutoJudgmentAttachment {
    pub mode: String,
    pub execution_class: String,
    pub outcome: Option<String>,
    pub trace_digest: String,
    pub escalation_reasons: Vec<String>,
    #[serde(default)]
    pub notarization: Option<Notarization>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaseRecord {
    pub schema: String,
    pub case_id: String,
    pub charter_id: String,
    pub opened_by: String,
    pub party: String,
    pub as_of_date: String,
    pub facts_digest: String,
    pub fact_ids: Vec<String>,
    pub auto_judgment: Option<AutoJudgmentAttachment>,
    pub sig_set: Vec<SignatureObj>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChallengeRecord {
    pub schema: String,
    pub case_id: String,
    pub grounds: String,
    pub evidence_digest: Option<String>,
    pub challenger: String,
    pub sig: SignatureObj,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BeaconRoundRecord {
    pub schema: String,
    pub network: String,
    pub round: u64,
    pub value: String,
    pub sig: SignatureObj,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelRunItem {
    pub model_id: String,
    pub model_digest: String,
    pub outcome: String,
    pub reasons_digest: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PanelRunRecord {
    pub schema: String,
    pub case_id: String,
    pub level: usize,
    pub operator_id: String,
    pub input_digest: String,
    #[serde(default)]
    pub salt: Option<String>,
    #[serde(default)]
    pub inference_proof_ids: Vec<String>,
    pub runs: Vec<ModelRunItem>,
    pub sig: SignatureObj,
    pub notarization: Notarization,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviationSpec {
    pub reasons: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecisionRecord {
    pub schema: String,
    pub case_id: String,
    pub level: usize,
    pub outcome: String,
    pub reasons: String,
    #[serde(default)]
    pub cited_provisions: Vec<String>,
    #[serde(default)]
    pub deviation: Option<DeviationSpec>,
    pub sig_set: Vec<SignatureObj>,
    #[serde(default)]
    pub notarization: Option<Notarization>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppealRecord {
    pub schema: String,
    pub case_id: String,
    pub from_level: usize,
    pub grounds: String,
    pub sig: SignatureObj,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CourtOrderRecord {
    pub schema: String,
    pub order_id: String,
    pub case_id: String,
    pub level: usize,
    pub authority_id: String,
    pub order_kind: String,
    #[serde(default)]
    pub fork_id: Option<String>,
    #[serde(default)]
    pub court_flag: Option<Value>,
    #[serde(default)]
    pub closure: Option<Value>,
    pub sig_set: Vec<SignatureObj>,
    pub notarization: Notarization,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LedgerEntry {
    pub time: String,
    pub record: Value,
}

pub fn validate_unique_keys(keys: &[String]) -> Result<Vec<PublicKey>, String> {
    let mut out = Vec::with_capacity(keys.len());
    let mut seen = BTreeSet::new();
    for k in keys {
        let pk = PublicKey::from_hex(k)
            .ok_or_else(|| format!("invalid or small-order Ed25519 key: {k}"))?;
        if !seen.insert(k.clone()) {
            return Err(format!("duplicate key: {k}"));
        }
        out.push(pk);
    }
    Ok(out)
}

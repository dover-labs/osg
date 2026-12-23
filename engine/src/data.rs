use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;

use crate::error::EngineError;
use crate::strict_json::{parse_strict_json, parse_strict_jsonl};
use crate::types::{format_minor_units, parse_amount_minor_units, Date, Ratio, Value};

#[derive(Debug, Clone, Deserialize)]
pub struct JurisdictionData {
    pub id: String,
    #[serde(default)]
    pub authorities: Vec<AuthorityRecord>,
    #[serde(default)]
    pub closing_authorities: Vec<AuthorityRecord>,
}

impl JurisdictionData {
    pub fn all_authorities(&self) -> &[AuthorityRecord] {
        if !self.authorities.is_empty() {
            &self.authorities
        } else {
            &self.closing_authorities
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct AuthorityRecord {
    pub id: String,
    #[serde(default)]
    pub can_close_acts: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ProvisionAddress {
    pub act: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ProvisionRecord {
    pub address_id: String,
    pub address: ProvisionAddress,
    pub valid_from: String,
    pub version: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ConstantRecord {
    pub name: String,
    pub value: JsonValue,
    pub unit: String,
    pub address: String,
}

#[derive(Debug, Clone)]
pub struct ParsedConstant {
    pub name: String,
    pub value: Value,
    pub raw_value: String,
    pub unit: String,
    pub address: String,
    pub overridden: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct VersionDates {
    pub effect_start: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct DiffEntry {
    pub address_id: String,
    #[serde(default)]
    pub effect_start: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RevokeEntry {
    pub address_id: String,
    pub revoked_from: Option<String>,
    #[serde(default)]
    pub effect_start: Option<String>,
    #[serde(default)]
    pub partial: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct VersionDiffRecord {
    pub amending_act: String,
    pub dates: VersionDates,
    #[serde(default)]
    pub adds: Vec<DiffEntry>,
    #[serde(default)]
    pub changes: Vec<DiffEntry>,
    #[serde(default)]
    pub revokes: Vec<RevokeEntry>,
}

#[derive(Debug, Clone)]
pub struct VersionTargetInfo {
    pub effect_start: Date,
    pub owning_act: String,
}

#[derive(Debug, Clone)]
pub struct RevocationInfo {
    pub revoking_act: String,
    pub effect_start: Option<Date>,
}

#[derive(Debug, Clone, Default)]
pub struct VersionIndex {
    pub acts: BTreeMap<String, Option<Date>>,
    pub act_max_effect_start: BTreeMap<String, Option<Date>>,
    pub targets: BTreeMap<String, VersionTargetInfo>,
    pub provision_explicit_effect_starts: BTreeMap<String, Date>,
    pub revocations: BTreeMap<String, Vec<RevocationInfo>>,
}

impl VersionIndex {
    pub fn build(diffs: &[VersionDiffRecord]) -> Result<Self, EngineError> {
        let mut idx = Self::default();
        for diff in diffs {
            let act_eff = diff.dates.effect_start.as_deref().map(Date::parse).transpose()?;
            let mut max_eff = act_eff;
            let mut has_unknown_eff = act_eff.is_none();
            idx.acts.insert(diff.amending_act.clone(), act_eff);
            if let Some(d) = act_eff {
                idx.targets.insert(
                    diff.amending_act.clone(),
                    VersionTargetInfo {
                        effect_start: d,
                        owning_act: diff.amending_act.clone(),
                    },
                );
            }

            for entry in diff.adds.iter().chain(diff.changes.iter()) {
                let entry_eff = match entry.effect_start.as_deref() {
                    Some(s) => {
                        let d = Date::parse(s)?;
                        idx.provision_explicit_effect_starts
                            .insert(entry.address_id.clone(), d);
                        max_eff = Some(max_eff.map_or(d, |cur| cur.max(d)));
                        Some(d)
                    }
                    None => act_eff,
                };
                if let Some(d) = entry_eff {
                    idx.targets.insert(
                        entry.address_id.clone(),
                        VersionTargetInfo {
                            effect_start: d,
                            owning_act: diff.amending_act.clone(),
                        },
                    );
                }
            }

            for rev in diff.revokes.iter().filter(|r| !r.partial) {
                let rev_date = rev
                    .effect_start
                    .as_deref()
                    .or(rev.revoked_from.as_deref())
                    .map(Date::parse)
                    .transpose()?
                    .or(act_eff);
                if let Some(d) = rev_date {
                    max_eff = Some(max_eff.map_or(d, |cur| cur.max(d)));
                } else {
                    has_unknown_eff = true;
                }
                idx.revocations
                    .entry(rev.address_id.clone())
                    .or_default()
                    .push(RevocationInfo {
                        revoking_act: diff.amending_act.clone(),
                        effect_start: rev_date,
                    });
            }

            idx.act_max_effect_start.insert(
                diff.amending_act.clone(),
                if has_unknown_eff { None } else { max_eff },
            );
        }
        Ok(idx)
    }

    pub fn diff_carried_date_constants(&self, constants: &[ParsedConstant]) -> BTreeSet<String> {
        let mut carried = BTreeSet::new();
        for c in constants {
            let Value::Date(c_date) = c.value else {
                continue;
            };
            if c.unit != "date" {
                continue;
            }
            let explicit_match = self
                .provision_explicit_effect_starts
                .get(&c.address)
                .is_some_and(|d| *d == c_date);
            let act_match = c
                .address
                .split_once(':')
                .and_then(|(slug, _)| self.acts.get(slug))
                .and_then(|d| *d)
                .is_some_and(|d| d == c_date);
            if explicit_match || act_match {
                carried.insert(c.name.clone());
            }
        }
        carried
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct ForkBranchRecord {
    pub id: String,
    #[serde(default)]
    pub obligation_rank: Option<i128>,
    #[serde(default)]
    pub obligation_rank_fallback: Option<i128>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PreClosureSubjectRecord {
    pub level: u8,
    pub state: String,
    pub working_branch: Option<String>,
    #[serde(default)]
    pub owner_reviewed: Option<bool>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SubjectForkRecord {
    pub level: Option<u8>,
    pub state: String,
    pub working_branch: Option<String>,
    #[serde(default)]
    pub see_fork: Option<String>,
    #[serde(default)]
    pub pre_closure: Option<PreClosureSubjectRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClosureRecord {
    pub act: String,
    pub author: String,
    pub operation: String,
    pub scope: String,
    pub source: String,
    pub valid_from: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_branch: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ReopenedRecord {
    #[serde(default)]
    pub valid_from: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ForkRecord {
    pub id: String,
    pub provisions: Vec<String>,
    pub branches: Vec<ForkBranchRecord>,
    #[serde(default)]
    pub subjects: Option<BTreeMap<String, SubjectForkRecord>>,
    #[serde(default)]
    pub default_branch: Option<String>,
    #[serde(default)]
    pub closure: Option<ClosureRecord>,
    #[serde(default)]
    pub reopened: Option<ReopenedRecord>,
    #[serde(default)]
    pub court: Option<JsonValue>,
    #[serde(default)]
    pub owner_reviewed: Option<bool>,
    #[serde(default)]
    pub canons: Option<Vec<String>>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct EvidenceSupport {
    pub fork_id: Option<String>,
    pub branch: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct EvidenceRecord {
    pub id: String,
    pub date: String,
    pub publisher_type: String,
    pub mode: String,
    #[serde(default)]
    pub reads: Vec<String>,
    #[serde(default)]
    pub stale: bool,
    #[serde(default)]
    pub supports: Option<EvidenceSupport>,
    #[serde(default)]
    pub in_scope_subjects: Option<Vec<String>>,
}

pub struct SliceBundle {
    pub jurisdiction: JurisdictionData,
    pub provisions_by_id: BTreeMap<String, Vec<ProvisionRecord>>,
    pub constants: BTreeMap<String, ParsedConstant>,
    pub constant_list: Vec<ParsedConstant>,
    pub forks: BTreeMap<String, ForkRecord>,
    pub evidence: Vec<EvidenceRecord>,
    pub versions: VersionIndex,
}

impl SliceBundle {
    pub fn from_texts(
        jurisdiction_json: &str,
        provisions_jsonl: &str,
        constants_jsonl: &str,
        forks_jsonl: &str,
        evidence_jsonl: &str,
        version_diff_jsons: &[&str],
    ) -> Result<Self, EngineError> {
        let jurisdiction: JurisdictionData = parse_strict_json(jurisdiction_json)?;
        let mut provisions_by_id: BTreeMap<String, Vec<ProvisionRecord>> = BTreeMap::new();
        for p in parse_strict_jsonl::<ProvisionRecord>(provisions_jsonl)? {
            provisions_by_id.entry(p.address_id.clone()).or_default().push(p);
        }

        let const_records: Vec<ConstantRecord> = parse_strict_jsonl(constants_jsonl)?;
        let mut constants = BTreeMap::new();
        let mut constant_list = Vec::with_capacity(const_records.len());
        for c in const_records {
            let (value, raw_value) = parse_constant_value(&c.unit, &c.value)?;
            let parsed = ParsedConstant {
                name: c.name,
                value,
                raw_value,
                unit: c.unit,
                address: c.address,
                overridden: false,
            };
            if constants.contains_key(&parsed.name) {
                return Err(EngineError::InvalidData(format!(
                    "duplicate constant '{}'",
                    parsed.name
                )));
            }
            constants.insert(parsed.name.clone(), parsed.clone());
            constant_list.push(parsed);
        }

        let mut forks = BTreeMap::new();
        for f in parse_strict_jsonl::<ForkRecord>(forks_jsonl)? {
            if forks.contains_key(&f.id) {
                return Err(EngineError::InvalidData(format!("duplicate fork '{}'", f.id)));
            }
            forks.insert(f.id.clone(), f);
        }

        let evidence: Vec<EvidenceRecord> = parse_strict_jsonl(evidence_jsonl)?;
        let diffs: Vec<VersionDiffRecord> = version_diff_jsons
            .iter()
            .map(|vj| parse_strict_json(vj))
            .collect::<Result<_, _>>()?;
        let versions = VersionIndex::build(&diffs)?;

        Ok(Self {
            jurisdiction,
            provisions_by_id,
            constants,
            constant_list,
            forks,
            evidence,
            versions,
        })
    }
}

fn json_i64(n: &serde_json::Number) -> Result<i64, EngineError> {
    n.as_i64()
        .ok_or_else(|| EngineError::NonIntegerJsonNumber(n.to_string()))
}

pub fn parse_constant_value(unit: &str, raw: &JsonValue) -> Result<(Value, String), EngineError> {
    match unit {
        "date" => {
            let s = raw
                .as_str()
                .ok_or_else(|| EngineError::InvalidData("date constant must be string".into()))?;
            let d = Date::parse(s)?;
            Ok((Value::Date(d), d.to_iso()))
        }
        "ratio" => match raw {
            JsonValue::String(s) => Ok((Value::Ratio(Ratio::parse_decimal(s)?), s.trim().into())),
            JsonValue::Number(n) => {
                let i = json_i64(n)?;
                Ok((Value::Ratio(Ratio::new(i128::from(i), 1)?), i.to_string()))
            }
            _ => Err(EngineError::InvalidData(
                "ratio constant must be string or integer".into(),
            )),
        },
        "int" => match raw {
            JsonValue::Number(n) => {
                let i = json_i64(n)?;
                Ok((Value::Int(i128::from(i)), i.to_string()))
            }
            JsonValue::String(s) => {
                let i: i128 = s
                    .trim()
                    .parse()
                    .map_err(|_| EngineError::InvalidNumber(format!("invalid int '{s}'")))?;
                Ok((Value::Int(i), i.to_string()))
            }
            _ => Err(EngineError::InvalidData(
                "int constant must be integer or integer string".into(),
            )),
        },
        other_unit => {
            let minor = match raw {
                JsonValue::String(s) => parse_amount_minor_units(s)?,
                JsonValue::Number(n) => i128::from(json_i64(n)?)
                    .checked_mul(100)
                    .ok_or_else(|| EngineError::ArithmeticOverflow("amount constant".into()))?,
                _ => {
                    return Err(EngineError::InvalidData(format!(
                        "amount constant (unit '{other_unit}') must be string or integer"
                    )));
                }
            };
            Ok((
                Value::Amount {
                    minor,
                    unit: other_unit.to_string(),
                },
                format_minor_units(minor),
            ))
        }
    }
}

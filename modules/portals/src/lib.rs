// SPDX-License-Identifier: Apache-2.0
//! OSG Module 03: Data Stream Portals. Authenticated fact streams with freshness,
//! revocation, conflict detection, and Module 04 assurance policy enforcement.

#![deny(
    unsafe_op_in_unsafe_fn,
    clippy::float_arithmetic,
    clippy::float_cmp,
    clippy::float_cmp_const
)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use osg_assurance::{
    canonical_json, domain_digest, parse_iso_date, parse_utc_timestamp, valid_sha256_id,
    verify_notarization, AssurancePolicy, KeyResolver, Notarization, PublicKey,
    SignatureObj, DOMAIN_SIG,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PortalError {
    InvalidPortal { message: String },
    MissingPolicy { portal_id: String, policy_digest: String },
    UnauthorizedField { portal_id: String, field: String },
    InvalidFact { fact_id: String, reason: String },
    AssuranceFailed { fact_id: String, failures: Vec<String> },
    StaleFact { field: String, fact_id: String, age_seconds: i64, max_staleness_seconds: i64 },
    RevokedFact { field: String, fact_id: String },
    ConflictingFacts { field: String, fact_ids: Vec<String> },
    MissingFact { field: String, portal_id: String },
}

impl fmt::Display for PortalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPortal { message } => write!(f, "invalid portal: {message}"),
            Self::MissingPolicy { portal_id, policy_digest } => {
                write!(f, "missing assurance policy {policy_digest} for portal {portal_id}")
            }
            Self::UnauthorizedField { portal_id, field } => {
                write!(f, "portal {portal_id} is not authorized to emit field {field}")
            }
            Self::InvalidFact { fact_id, reason } => write!(f, "invalid fact {fact_id}: {reason}"),
            Self::AssuranceFailed { fact_id, failures } => {
                write!(f, "fact {fact_id} failed assurance policy: {}", failures.join("; "))
            }
            Self::StaleFact { field, fact_id, age_seconds, max_staleness_seconds } => {
                write!(
                    f,
                    "stale fact {fact_id} for field {field}: age {age_seconds}s > max {max_staleness_seconds}s"
                )
            }
            Self::RevokedFact { field, fact_id } => {
                write!(f, "fact {fact_id} for field {field} was revoked")
            }
            Self::ConflictingFacts { field, fact_ids } => {
                write!(f, "conflicting active facts for field {field}: {}", fact_ids.join(", "))
            }
            Self::MissingFact { field, portal_id } => {
                write!(f, "missing active verified fact for field {field} from portal {portal_id}")
            }
        }
    }
}

impl std::error::Error for PortalError {}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublisherSpec {
    pub id: String,
    pub keys: Vec<String>,
    pub threshold: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Portal {
    pub schema: String,
    pub portal_id: String,
    pub jurisdiction_id: String,
    pub stream_kind: String,
    pub publishers: Vec<PublisherSpec>,
    pub fact_keys: Vec<String>,
    pub max_staleness_seconds: i64,
    pub policy_digest: String,
}

impl Portal {
    pub fn validate(&self) -> Result<(), PortalError> {
        let bad = |msg: &str| PortalError::InvalidPortal { message: msg.into() };
        if self.schema != "osg.portal/1" {
            return Err(bad("schema must be osg.portal/1"));
        }
        if !matches!(
            self.stream_kind.as_str(),
            "official_gazette" | "registry" | "court_docket" | "regulator_feed" | "telemetry"
        ) {
            return Err(bad("invalid stream_kind"));
        }
        if self.publishers.is_empty() || self.fact_keys.is_empty() {
            return Err(bad("publishers and fact_keys must be non-empty"));
        }
        if self.max_staleness_seconds < 1 {
            return Err(bad("max_staleness_seconds must be >= 1"));
        }
        if !valid_sha256_id(&self.policy_digest) {
            return Err(bad("invalid policy_digest"));
        }
        let mut pub_ids = BTreeSet::new();
        let mut seen_keys = BTreeSet::new();
        for p in &self.publishers {
            if !pub_ids.insert(&p.id) {
                return Err(bad("duplicate publisher id"));
            }
            if p.threshold == 0 || p.threshold > p.keys.len() {
                return Err(bad("publisher threshold out of range"));
            }
            for k in &p.keys {
                if PublicKey::from_hex(k).is_none() {
                    return Err(bad("invalid or small-order Ed25519 publisher key"));
                }
                if !seen_keys.insert(k.clone()) {
                    return Err(bad("duplicate publisher key"));
                }
            }
        }
        let mut fk = BTreeSet::new();
        for f in &self.fact_keys {
            if !fk.insert(f) {
                return Err(bad("duplicate fact_key"));
            }
        }
        Ok(())
    }

    pub fn publisher(&self, id: &str) -> Option<&PublisherSpec> {
        self.publishers.iter().find(|p| p.id == id)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PortalFact {
    pub schema: String,
    pub fact_id: String,
    pub portal_id: String,
    pub publisher_id: String,
    pub subject_id: String,
    pub field: String,
    pub value: Value,
    pub observed_at: String,
    pub valid_from: String,
    pub valid_until: Option<String>,
    pub supersedes: Option<String>,
    pub sig_set: Vec<SignatureObj>,
    pub notarization: Notarization,
}

impl PortalFact {
    pub fn compute_id(&self) -> Result<String, PortalError> {
        let unsigned = json!({
            "schema": self.schema,
            "portal_id": self.portal_id,
            "publisher_id": self.publisher_id,
            "subject_id": self.subject_id,
            "field": self.field,
            "value": self.value,
            "observed_at": self.observed_at,
            "valid_from": self.valid_from,
            "valid_until": self.valid_until,
            "supersedes": self.supersedes,
        });
        domain_digest("osg", "fact", &unsigned).map_err(|e| PortalError::InvalidFact {
            fact_id: self.fact_id.clone(),
            reason: e.0,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FactRevocation {
    pub schema: String,
    pub portal_id: String,
    pub publisher_id: String,
    pub fact_id: String,
    pub revoked_at: String,
    pub reason: String,
    pub sig_set: Vec<SignatureObj>,
}

impl FactRevocation {
    pub fn compute_id(&self) -> Result<String, PortalError> {
        let unsigned = json!({
            "schema": self.schema,
            "portal_id": self.portal_id,
            "publisher_id": self.publisher_id,
            "fact_id": self.fact_id,
            "revoked_at": self.revoked_at,
            "reason": self.reason,
        });
        domain_digest("osg", "fact-revocation", &unsigned).map_err(|e| PortalError::InvalidFact {
            fact_id: self.fact_id.clone(),
            reason: e.0,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedFieldProvenance {
    pub field: String,
    pub fact_id: String,
    pub portal_id: String,
    pub publisher_id: String,
    pub observed_at: String,
    pub trust_level: Option<u8>,
    pub policy_digest: String,
    pub accepted_measurements: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedFactsSnapshot {
    pub subject_id: String,
    pub as_of_date: String,
    pub at_ts: i64,
    pub facts: BTreeMap<String, Value>,
    pub facts_digest: String,
    pub provenance: Vec<VerifiedFieldProvenance>,
}

pub fn verify_threshold_sigs(
    publisher: &PublisherSpec,
    sig_set: &[SignatureObj],
    subject_id: &str,
) -> Result<(), String> {
    let mut allowed = BTreeMap::new();
    for hex_k in &publisher.keys {
        let pk = PublicKey::from_hex(hex_k).ok_or("invalid publisher key")?;
        allowed.insert(pk.key_id(), pk);
    }
    let mut verified = BTreeSet::new();
    for sig in sig_set {
        let Some(pk) = allowed.get(&sig.key_id) else {
            return Err(format!("signer {} not listed for publisher {}", sig.key_id, publisher.id));
        };
        if !verified.insert(sig.key_id.clone()) {
            return Err(format!("duplicate signer {}", sig.key_id));
        }
        if !sig.verify(pk, "osg", DOMAIN_SIG, subject_id) {
            return Err(format!("invalid signature from {}", sig.key_id));
        }
    }
    if verified.len() < publisher.threshold {
        return Err(format!(
            "insufficient signatures: {} < {}",
            verified.len(),
            publisher.threshold
        ));
    }
    Ok(())
}

pub struct PortalVerifyRequest<'a> {
    pub portals: &'a [Portal],
    pub policies_by_digest: &'a BTreeMap<String, AssurancePolicy>,
    pub required_portals: &'a BTreeMap<String, String>,
    pub facts: &'a [PortalFact],
    pub revocations: &'a [FactRevocation],
    pub extra_keys: &'a KeyResolver,
    pub subject_id: &'a str,
    pub as_of_date: &'a str,
    pub at_ts: i64,
}

/// Verify portal facts against registered portals, Module 04 policies, revocations,
/// supersession, staleness bounds, and conflict checks, producing a deterministic
/// `VerifiedFactsSnapshot` ready for `osg-engine`.
pub fn verify_portal_facts(req: &PortalVerifyRequest<'_>) -> Result<VerifiedFactsSnapshot, PortalError> {
    let PortalVerifyRequest {
        portals,
        policies_by_digest,
        required_portals,
        facts,
        revocations,
        extra_keys,
        subject_id,
        as_of_date,
        at_ts,
    } = *req;
    let as_of = parse_iso_date(as_of_date).map_err(|e| PortalError::InvalidPortal { message: e.0 })?;

    let mut portal_map: BTreeMap<&str, &Portal> = BTreeMap::new();
    let mut resolver = extra_keys.clone();
    for portal in portals {
        portal.validate()?;
        if portal_map.insert(portal.portal_id.as_str(), portal).is_some() {
            return Err(PortalError::InvalidPortal {
                message: format!("duplicate portal_id: {}", portal.portal_id),
            });
        }
        for p in &portal.publishers {
            for k in &p.keys {
                let _ = resolver.insert_hex(k);
            }
        }
    }

    for (field, portal_id) in required_portals {
        let Some(portal) = portal_map.get(portal_id.as_str()) else {
            return Err(PortalError::InvalidPortal {
                message: format!("required portal {portal_id} is not registered"),
            });
        };
        if !portal.fact_keys.iter().any(|k| k == field) {
            return Err(PortalError::UnauthorizedField {
                portal_id: portal_id.clone(),
                field: field.clone(),
            });
        }
        if !policies_by_digest.contains_key(&portal.policy_digest) {
            return Err(PortalError::MissingPolicy {
                portal_id: portal_id.clone(),
                policy_digest: portal.policy_digest.clone(),
            });
        }
    }

    // Collect verified revocations effective at or before `at_ts`, scoped by (portal_id, fact_id).
    let mut revoked_ids: BTreeSet<(String, String)> = BTreeSet::new();
    for rev in revocations {
        if rev.schema != "osg.fact-revocation/1" {
            return Err(PortalError::InvalidFact {
                fact_id: rev.fact_id.clone(),
                reason: "invalid revocation schema".into(),
            });
        }
        let rev_ts = parse_utc_timestamp(&rev.revoked_at).map_err(|e| PortalError::InvalidFact {
            fact_id: rev.fact_id.clone(),
            reason: e.0,
        })?;
        if rev_ts > at_ts {
            continue;
        }
        let Some(portal) = portal_map.get(rev.portal_id.as_str()) else {
            continue;
        };
        let Some(pub_spec) = portal.publisher(&rev.publisher_id) else {
            return Err(PortalError::InvalidFact {
                fact_id: rev.fact_id.clone(),
                reason: format!("unknown revocation publisher {}", rev.publisher_id),
            });
        };
        let rev_id = rev.compute_id()?;
        verify_threshold_sigs(pub_spec, &rev.sig_set, &rev_id).map_err(|e| {
            PortalError::InvalidFact {
                fact_id: rev.fact_id.clone(),
                reason: format!("revocation signature failed: {e}"),
            }
        })?;
        revoked_ids.insert((rev.portal_id.clone(), rev.fact_id.clone()));
    }

    // Validate all candidate facts for this subject bound to required portals.
    struct ValidCandidate<'a> {
        fact: &'a PortalFact,
        obs_ts: i64,
        trust_level: Option<u8>,
        policy_digest: String,
        accepted_measurements: Vec<String>,
    }

    fn rejection_rank(err: &PortalError) -> u8 {
        match err {
            PortalError::AssuranceFailed { .. } => 3,
            PortalError::RevokedFact { .. } => 2,
            PortalError::StaleFact { .. } => 1,
            _ => 0,
        }
    }

    let mut verified_by_id: BTreeMap<String, ValidCandidate<'_>> = BTreeMap::new();
    let mut best_rejection_by_field: BTreeMap<String, PortalError> = BTreeMap::new();
    let mut record_rejection = |field: &str, err: PortalError| {
        let replace = best_rejection_by_field
            .get(field)
            .map(|prev| rejection_rank(&err) > rejection_rank(prev))
            .unwrap_or(true);
        if replace {
            best_rejection_by_field.insert(field.to_string(), err);
        }
    };

    for fact in facts {
        if fact.subject_id != subject_id {
            continue;
        }
        let Some(expected_portal) = required_portals.get(&fact.field) else {
            continue;
        };
        if &fact.portal_id != expected_portal {
            continue;
        }
        if fact.schema != "osg.fact/1" {
            return Err(PortalError::InvalidFact {
                fact_id: fact.fact_id.clone(),
                reason: "schema must be osg.fact/1".into(),
            });
        }
        let portal = portal_map[fact.portal_id.as_str()];
        let Some(pub_spec) = portal.publisher(&fact.publisher_id) else {
            return Err(PortalError::InvalidFact {
                fact_id: fact.fact_id.clone(),
                reason: format!("unknown publisher {}", fact.publisher_id),
            });
        };
        let recomputed = fact.compute_id()?;
        if recomputed != fact.fact_id {
            return Err(PortalError::InvalidFact {
                fact_id: fact.fact_id.clone(),
                reason: "fact_id digest mismatch".into(),
            });
        }
        if let Some(ref sup) = fact.supersedes {
            if !valid_sha256_id(sup) || sup == &fact.fact_id {
                return Err(PortalError::InvalidFact {
                    fact_id: fact.fact_id.clone(),
                    reason: "invalid or self-referential supersedes pointer".into(),
                });
            }
        }
        // Reject floats / illegal JSON values inside fact.value.
        canonical_json(&fact.value).map_err(|e| PortalError::InvalidFact {
            fact_id: fact.fact_id.clone(),
            reason: e.0,
        })?;

        verify_threshold_sigs(pub_spec, &fact.sig_set, &fact.fact_id).map_err(|e| {
            PortalError::InvalidFact {
                fact_id: fact.fact_id.clone(),
                reason: e,
            }
        })?;

        if fact.notarization.subject_id != fact.fact_id || fact.notarization.subject_kind != "fact" {
            return Err(PortalError::InvalidFact {
                fact_id: fact.fact_id.clone(),
                reason: "notarization subject_id or subject_kind mismatch".into(),
            });
        }
        let policy = &policies_by_digest[&portal.policy_digest];
        let report = verify_notarization(&fact.notarization, policy, &resolver, None);
        if !report.policy_passed {
            record_rejection(
                &fact.field,
                PortalError::AssuranceFailed {
                    fact_id: fact.fact_id.clone(),
                    failures: report.failures,
                },
            );
            continue;
        }

        let obs_ts = parse_utc_timestamp(&fact.observed_at).map_err(|e| PortalError::InvalidFact {
            fact_id: fact.fact_id.clone(),
            reason: e.0,
        })?;
        if obs_ts > at_ts {
            continue;
        }
        if revoked_ids.contains(&(fact.portal_id.clone(), fact.fact_id.clone())) {
            record_rejection(
                &fact.field,
                PortalError::RevokedFact {
                    field: fact.field.clone(),
                    fact_id: fact.fact_id.clone(),
                },
            );
            continue;
        }
        let age = at_ts.saturating_sub(obs_ts);
        if age > portal.max_staleness_seconds {
            record_rejection(
                &fact.field,
                PortalError::StaleFact {
                    field: fact.field.clone(),
                    fact_id: fact.fact_id.clone(),
                    age_seconds: age,
                    max_staleness_seconds: portal.max_staleness_seconds,
                },
            );
            continue;
        }
        let vf = parse_iso_date(&fact.valid_from).map_err(|e| PortalError::InvalidFact {
            fact_id: fact.fact_id.clone(),
            reason: e.0,
        })?;
        if let Some(vu_str) = &fact.valid_until {
            let vu = parse_iso_date(vu_str).map_err(|e| PortalError::InvalidFact {
                fact_id: fact.fact_id.clone(),
                reason: e.0,
            })?;
            if vu < vf {
                return Err(PortalError::InvalidFact {
                    fact_id: fact.fact_id.clone(),
                    reason: "valid_until precedes valid_from".into(),
                });
            }
            if as_of > vu {
                continue;
            }
        }
        if as_of < vf {
            continue;
        }
        verified_by_id.entry(fact.fact_id.clone()).or_insert(ValidCandidate {
            fact,
            obs_ts,
            trust_level: report.trust_level,
            policy_digest: report.policy_digest,
            accepted_measurements: report.accepted_measurements,
        });
    }

    // Validate scoped, chronological, acyclic supersession per (portal_id, subject_id, field).
    let mut superseded_ids: BTreeSet<&str> = BTreeSet::new();
    for cand in verified_by_id.values() {
        let Some(ref target_id) = cand.fact.supersedes else {
            continue;
        };
        if let Some(target) = verified_by_id.get(target_id) {
            if target.fact.portal_id != cand.fact.portal_id
                || target.fact.subject_id != cand.fact.subject_id
                || target.fact.field != cand.fact.field
            {
                return Err(PortalError::InvalidFact {
                    fact_id: cand.fact.fact_id.clone(),
                    reason: format!("cross-field or cross-portal supersession of {target_id}"),
                });
            }
            if cand.obs_ts < target.obs_ts {
                return Err(PortalError::InvalidFact {
                    fact_id: cand.fact.fact_id.clone(),
                    reason: format!("superseding fact precedes observed_at of {target_id}"),
                });
            }
            // Detect supersession cycles starting at cand.fact.fact_id.
            let mut cursor = Some(target_id.as_str());
            let mut visited = BTreeSet::new();
            visited.insert(cand.fact.fact_id.as_str());
            while let Some(id) = cursor {
                if !visited.insert(id) {
                    return Err(PortalError::InvalidFact {
                        fact_id: cand.fact.fact_id.clone(),
                        reason: "supersession cycle detected".into(),
                    });
                }
                cursor = verified_by_id
                    .get(id)
                    .and_then(|c| c.fact.supersedes.as_deref());
            }
            superseded_ids.insert(target_id.as_str());
        }
    }

    let mut facts_out: BTreeMap<String, Value> = BTreeMap::new();
    let mut provenance: Vec<VerifiedFieldProvenance> = Vec::new();
    let mut fact_ids: Vec<String> = Vec::new();

    for (field, portal_id) in required_portals {
        let mut active: Vec<&ValidCandidate<'_>> = verified_by_id
            .values()
            .filter(|c| c.fact.field == *field && !superseded_ids.contains(c.fact.fact_id.as_str()))
            .collect();
        // Deterministic ordering independent of input array permutation: newest obs_ts, then lowest fact_id.
        active.sort_by(|a, b| {
            b.obs_ts
                .cmp(&a.obs_ts)
                .then_with(|| a.fact.fact_id.cmp(&b.fact.fact_id))
        });

        if active.is_empty() {
            if let Some(err) = best_rejection_by_field.remove(field) {
                return Err(err);
            }
            return Err(PortalError::MissingFact {
                field: field.clone(),
                portal_id: portal_id.clone(),
            });
        }

        if active.len() > 1 {
            let first_val = &active[0].fact.value;
            if active.iter().any(|c| &c.fact.value != first_val) {
                let mut ids: Vec<String> = active.iter().map(|c| c.fact.fact_id.clone()).collect();
                ids.sort();
                return Err(PortalError::ConflictingFacts {
                    field: field.clone(),
                    fact_ids: ids,
                });
            }
        }

        let chosen = active[0];
        facts_out.insert(field.clone(), chosen.fact.value.clone());
        fact_ids.push(chosen.fact.fact_id.clone());
        provenance.push(VerifiedFieldProvenance {
            field: field.clone(),
            fact_id: chosen.fact.fact_id.clone(),
            portal_id: chosen.fact.portal_id.clone(),
            publisher_id: chosen.fact.publisher_id.clone(),
            observed_at: chosen.fact.observed_at.clone(),
            trust_level: chosen.trust_level,
            policy_digest: chosen.policy_digest.clone(),
            accepted_measurements: chosen.accepted_measurements.clone(),
        });
    }

    fact_ids.sort();
    let snapshot_val = json!({
        "subject_id": subject_id,
        "as_of_date": as_of_date,
        "at_ts": at_ts,
        "facts": facts_out,
        "fact_ids": fact_ids,
    });
    let facts_digest = domain_digest("osg", "facts-snapshot", &snapshot_val)
        .map_err(|e| PortalError::InvalidPortal { message: e.0 })?;

    Ok(VerifiedFactsSnapshot {
        subject_id: subject_id.to_string(),
        as_of_date: as_of_date.to_string(),
        at_ts,
        facts: facts_out,
        facts_digest,
        provenance,
    })
}

// SPDX-License-Identifier: Apache-2.0
//! OSG Module 02 Decision & Court Ledger.
//!
//! Unites Rito bounded dispute windows with multi-level court charters, silence
//! semantics, beacon-drawn attested judgment panels, visible deviations, appeals,
//! deterministic finality, and Module 01 court_flag / closure emission.

use std::collections::{BTreeMap, BTreeSet};

use osg_assurance::{
    canonical_json, domain_digest, hex_encode, parse_iso_date, parse_utc_timestamp,
    valid_sha256_id, verify_inference_proof, verify_model_manifest, verify_notarization,
    AssurancePolicy, InferenceProof, KeyResolver, ModelManifest, PublicKey, SignatureObj,
    DOMAIN_SIG, MANDATORY_LIMITATIONS,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::integrity::{
    build_fault_proof, compute_panel_commit_digest, draw_diverse_panel, enforce_genesis_separation,
    FaultProof, PanelCommitRecord, RewardClaim,
};
use crate::model::{
    validate_unique_keys, AppealRecord, AuthoritySpec, BeaconRoundRecord, CaseRecord,
    ChallengeRecord, Charter, CourtOrderRecord, DecisionRecord, GenesisRecord, LedgerEntry,
    OperatorSpec, PanelRunRecord, PartyRecord, SilenceRule, DECISIONS_LIMITATIONS,
};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PanelRunView {
    pub operator_id: String,
    pub model_id: String,
    pub model_digest: String,
    pub outcome: String,
    pub differs: Option<bool>,
    pub outside_tolerance: Option<bool>,
    pub trust_level: Option<u8>,
    pub accepted_measurements: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JudgmentView {
    pub level: usize,
    pub aggregation: String,
    pub panel: Vec<String>,
    pub commit_by: Option<i64>,
    pub commits: Vec<String>,
    pub run_by: i64,
    pub state: String,
    pub runs: Vec<PanelRunView>,
    pub absent: Vec<String>,
    pub aggregate: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviationView {
    pub level: usize,
    pub by: String,
    pub aggregate: String,
    pub outcome: String,
    pub reasons: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LevelHistoryItem {
    pub level: usize,
    pub started: i64,
    pub decided: Option<i64>,
    pub outcome: Option<String>,
    pub silence: Option<String>,
    pub judgment: Option<String>,
    pub appealed: Option<i64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmittedCourtOrder {
    pub order_id: String,
    pub level: usize,
    pub authority_id: String,
    pub order_kind: String,
    pub fork_id: Option<String>,
    pub closes_globally: bool,
    pub court_flag: Option<Value>,
    pub closure: Option<Value>,
    pub trust_level: Option<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaseStatus {
    pub case_id: String,
    pub charter_id: String,
    pub party: String,
    pub at: i64,
    pub as_of: i64,
    pub settled: bool,
    pub stage: String,
    pub finality_mode: Option<String>,
    pub level: usize,
    pub final_reached: bool,
    pub dispute_by: Option<i64>,
    pub decide_by: Option<i64>,
    pub appeal_by: Option<i64>,
    pub outcome: Option<String>,
    pub history: Vec<LevelHistoryItem>,
    pub judgments: Vec<JudgmentView>,
    pub deviations: Vec<DeviationView>,
    pub court_orders: Vec<EmittedCourtOrder>,
    pub fault_proofs: Vec<FaultProof>,
    pub limitations: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntryOutcome {
    pub index: usize,
    pub time: String,
    pub schema: String,
    pub accepted: bool,
    pub reason: Option<String>,
}

struct StoredParty {
    current_key: PublicKey,
    pending_key: Option<(PublicKey, i64)>,
}

struct StoredCase {
    opened_at: i64,
    rec: CaseRecord,
    challenge: Option<(i64, ChallengeRecord)>,
    panel_commits: BTreeMap<(usize, String), (i64, PanelCommitRecord)>,
    panel_runs: Vec<(i64, PanelRunRecord, Option<u8>, Vec<String>)>,
    decisions: BTreeMap<usize, (i64, DecisionRecord)>,
    appeals: BTreeMap<usize, (i64, AppealRecord)>,
    orders: Vec<(i64, CourtOrderRecord, Option<u8>)>,
    fault_proofs: Vec<(i64, FaultProof)>,
}

pub struct DecisionLedger {
    network: String,
    last_time: Option<i64>,
    rekey_delay_seconds: i64,
    authorities: BTreeMap<String, (AuthoritySpec, Vec<PublicKey>)>,
    registrars: BTreeMap<String, (AuthoritySpec, Vec<PublicKey>)>,
    operators: BTreeMap<String, (OperatorSpec, Vec<PublicKey>)>,
    beacon_pk: Option<PublicKey>,
    policies: BTreeMap<String, AssurancePolicy>,
    charters: BTreeMap<String, Charter>,
    model_manifests: BTreeMap<String, ModelManifest>,
    inference_proofs: BTreeMap<String, InferenceProof>,
    global_fault_proofs: Vec<(i64, FaultProof)>,
    all_keys: KeyResolver,
    reserved_keys: BTreeSet<String>,
    parties: BTreeMap<String, StoredParty>,
    beacons: Vec<(i64, u64, String)>,
    cases: BTreeMap<String, StoredCase>,
    initialized: bool,
}

impl Default for DecisionLedger {
    fn default() -> Self {
        Self::new()
    }
}

impl DecisionLedger {
    pub fn new() -> Self {
        Self {
            network: String::new(),
            last_time: None,
            rekey_delay_seconds: 0,
            authorities: BTreeMap::new(),
            registrars: BTreeMap::new(),
            operators: BTreeMap::new(),
            beacon_pk: None,
            policies: BTreeMap::new(),
            charters: BTreeMap::new(),
            model_manifests: BTreeMap::new(),
            inference_proofs: BTreeMap::new(),
            global_fault_proofs: Vec::new(),
            all_keys: KeyResolver::default(),
            reserved_keys: BTreeSet::new(),
            parties: BTreeMap::new(),
            beacons: Vec::new(),
            cases: BTreeMap::new(),
            initialized: false,
        }
    }

    pub fn add_extra_key(&mut self, pk: PublicKey) {
        self.all_keys.insert(pk);
    }

    pub fn global_fault_proofs(&self) -> Vec<FaultProof> {
        self.global_fault_proofs
            .iter()
            .map(|(_, fp)| fp.clone())
            .collect()
    }

    pub fn replay(
        &mut self,
        entries: &[LedgerEntry],
        extra_keys: &KeyResolver,
    ) -> Vec<EntryOutcome> {
        // Merge any enclave/operator hardware keys needed for Module 04 notarizations.
        let mut results = Vec::with_capacity(entries.len());
        for (idx, entry) in entries.iter().enumerate() {
            let schema = entry
                .record
                .get("schema")
                .and_then(Value::as_str)
                .unwrap_or("<missing>")
                .to_string();
            match self.apply_entry(entry, extra_keys) {
                Ok(()) => results.push(EntryOutcome {
                    index: idx,
                    time: entry.time.clone(),
                    schema,
                    accepted: true,
                    reason: None,
                }),
                Err(reason) => results.push(EntryOutcome {
                    index: idx,
                    time: entry.time.clone(),
                    schema,
                    accepted: false,
                    reason: Some(reason),
                }),
            }
        }
        results
    }

    pub fn apply_entry(
        &mut self,
        entry: &LedgerEntry,
        extra_keys: &KeyResolver,
    ) -> Result<(), String> {
        let ts = parse_utc_timestamp(&entry.time).map_err(|e| e.0)?;
        if let Some(prev) = self.last_time {
            if ts < prev {
                return Err("entry timestamp precedes last accepted entry".into());
            }
        }
        let schema = entry
            .record
            .get("schema")
            .and_then(Value::as_str)
            .ok_or("record missing schema")?;

        if schema == "osg.genesis/1" {
            if self.initialized {
                return Err("duplicate genesis entry".into());
            }
            let rec: GenesisRecord =
                serde_json::from_value(entry.record.clone()).map_err(|e| format!("genesis: {e}"))?;
            self.apply_genesis(ts, rec)?;
            self.last_time = Some(ts);
            return Ok(());
        }

        if !self.initialized {
            return Err("entry precedes genesis".into());
        }

        match schema {
            "osg.party/1" => {
                let rec: PartyRecord = serde_json::from_value(entry.record.clone())
                    .map_err(|e| format!("party: {e}"))?;
                self.apply_party(ts, rec)?;
            }
            "osg.case/1" => {
                let rec: CaseRecord = serde_json::from_value(entry.record.clone())
                    .map_err(|e| format!("case: {e}"))?;
                self.apply_case(ts, rec, extra_keys)?;
            }
            "osg.challenge/1" => {
                let rec: ChallengeRecord = serde_json::from_value(entry.record.clone())
                    .map_err(|e| format!("challenge: {e}"))?;
                self.apply_challenge(ts, rec)?;
            }
            "osg.beacon/1" => {
                let rec: BeaconRoundRecord = serde_json::from_value(entry.record.clone())
                    .map_err(|e| format!("beacon: {e}"))?;
                self.apply_beacon(ts, rec)?;
            }
            "osg.model-manifest/1" => {
                let rec: ModelManifest = serde_json::from_value(entry.record.clone())
                    .map_err(|e| format!("model-manifest: {e}"))?;
                self.apply_model_manifest(rec, extra_keys)?;
            }
            "osg.inference-proof/1" => {
                let rec: InferenceProof = serde_json::from_value(entry.record.clone())
                    .map_err(|e| format!("inference-proof: {e}"))?;
                self.apply_inference_proof(ts, rec, extra_keys)?;
            }
            "osg.panel-commit/1" => {
                let rec: PanelCommitRecord = serde_json::from_value(entry.record.clone())
                    .map_err(|e| format!("panel-commit: {e}"))?;
                self.apply_panel_commit(ts, rec)?;
            }
            "osg.panel-run/1" => {
                let rec: PanelRunRecord = serde_json::from_value(entry.record.clone())
                    .map_err(|e| format!("panel-run: {e}"))?;
                self.apply_panel_run(ts, rec, extra_keys)?;
            }
            "osg.decision/1" => {
                let rec: DecisionRecord = serde_json::from_value(entry.record.clone())
                    .map_err(|e| format!("decision: {e}"))?;
                self.apply_decision(ts, rec, extra_keys)?;
            }
            "osg.appeal/1" => {
                let rec: AppealRecord = serde_json::from_value(entry.record.clone())
                    .map_err(|e| format!("appeal: {e}"))?;
                self.apply_appeal(ts, rec)?;
            }
            "osg.court-order/1" => {
                let rec: CourtOrderRecord = serde_json::from_value(entry.record.clone())
                    .map_err(|e| format!("court-order: {e}"))?;
                self.apply_court_order(ts, rec, extra_keys)?;
            }
            other => return Err(format!("unknown record schema: {other}")),
        }

        self.last_time = Some(ts);
        Ok(())
    }

    fn record_digest_without(val: &Value, kind: &str, drop_fields: &[&str]) -> Result<String, String> {
        let mut obj = val.as_object().ok_or("record must be JSON object")?.clone();
        for f in drop_fields {
            obj.remove(*f);
        }
        domain_digest("osg", kind, &Value::Object(obj)).map_err(|e| e.0)
    }

    fn verify_threshold(
        keys: &[PublicKey],
        threshold: usize,
        sigs: &[SignatureObj],
        digest: &str,
    ) -> Result<(), String> {
        let allowed: BTreeMap<String, &PublicKey> = keys.iter().map(|k| (k.key_id(), k)).collect();
        let mut ok_set = BTreeSet::new();
        for s in sigs {
            let Some(pk) = allowed.get(&s.key_id) else {
                return Err(format!("unauthorized signer {}", s.key_id));
            };
            if !ok_set.insert(s.key_id.clone()) {
                return Err(format!("duplicate signer {}", s.key_id));
            }
            if !s.verify(pk, "osg", DOMAIN_SIG, digest) {
                return Err(format!("invalid signature from {}", s.key_id));
            }
        }
        if ok_set.len() < threshold {
            return Err(format!("insufficient signatures: {} < {threshold}", ok_set.len()));
        }
        Ok(())
    }

    fn apply_genesis(&mut self, ts: i64, rec: GenesisRecord) -> Result<(), String> {
        enforce_genesis_separation(&rec)?;
        let created_ts = parse_utc_timestamp(&rec.created_at).map_err(|e| e.0)?;
        if created_ts > ts {
            return Err("genesis created_at exceeds entry time".into());
        }
        if rec.registrars.is_empty() || rec.authorities.is_empty() {
            return Err("genesis requires at least one authority and one registrar".into());
        }
        if rec.rekey_delay_seconds < 1 {
            return Err("rekey_delay_seconds must be >= 1".into());
        }
        let beacon_pk =
            PublicKey::from_hex(&rec.beacon.public_key).ok_or("invalid beacon public_key")?;

        let mut entity_ids = BTreeSet::new();
        let mut reserved = BTreeSet::new();
        let mut authorities = BTreeMap::new();
        let mut registrars = BTreeMap::new();
        let mut operators = BTreeMap::new();
        let mut resolver = KeyResolver::default();
        resolver.insert(beacon_pk.clone());

        let mut register_entity = |id: &str, keys: &[String], threshold: usize| -> Result<Vec<PublicKey>, String> {
            if !entity_ids.insert(id.to_string()) {
                return Err(format!("duplicate entity id: {id}"));
            }
            if threshold == 0 || threshold > keys.len() {
                return Err(format!("invalid threshold for {id}"));
            }
            let pks = validate_unique_keys(keys)?;
            for pk in &pks {
                if !reserved.insert(pk.key_id()) {
                    return Err(format!("key reused across entities: {}", pk.key_id()));
                }
                resolver.insert(pk.clone());
            }
            Ok(pks)
        };

        for a in &rec.authorities {
            let pks = register_entity(&a.id, &a.keys, a.threshold)?;
            authorities.insert(a.id.clone(), (a.clone(), pks));
        }
        for r in &rec.registrars {
            let pks = register_entity(&r.id, &r.keys, r.threshold)?;
            registrars.insert(r.id.clone(), (r.clone(), pks));
        }
        for o in &rec.operators {
            if o.keys.is_empty() {
                return Err(format!("operator {} has no keys", o.id));
            }
            let pks = register_entity(&o.id, &o.keys, 1)?;
            operators.insert(o.id.clone(), (o.clone(), pks));
        }

        let mut policies = BTreeMap::new();
        for p in &rec.assurance_policies {
            p.validate().map_err(|e| e.0)?;
            let d = p.digest().map_err(|e| e.0)?;
            policies.insert(d, p.clone());
        }
        for portal in &rec.portals {
            portal.validate().map_err(|e| e.to_string())?;
            if !policies.contains_key(&portal.policy_digest) {
                return Err(format!("portal {} references unknown policy", portal.portal_id));
            }
        }
        let mut charters = BTreeMap::new();
        for c in &rec.charters {
            c.validate(operators.len())?;
            if !policies.contains_key(&c.assurance_policy_digest) {
                return Err(format!("charter {} references unknown policy", c.charter_id));
            }
            for lvl in &c.levels {
                if !authorities.contains_key(&lvl.authority_id) {
                    return Err(format!("charter level authority {} not registered", lvl.authority_id));
                }
            }
            if charters.insert(c.charter_id.clone(), c.clone()).is_some() {
                return Err(format!("duplicate charter_id {}", c.charter_id));
            }
        }

        // Verify genesis signatures: every authority & registrar meets threshold; every operator signs >=1 key.
        let val = serde_json::to_value(&rec).map_err(|e| e.to_string())?;
        let gen_id = Self::record_digest_without(&val, "genesis", &["sig_set"])?;
        let mut sig_map: BTreeMap<&str, &SignatureObj> = BTreeMap::new();
        for s in &rec.sig_set {
            if sig_map.insert(s.key_id.as_str(), s).is_some() {
                return Err("duplicate signer in genesis sig_set".into());
            }
            let Some(pk) = resolver.get(&s.key_id) else {
                return Err(format!("unknown signer in genesis: {}", s.key_id));
            };
            if !s.verify(pk, "osg", DOMAIN_SIG, &gen_id) {
                return Err(format!("invalid genesis signature for {}", s.key_id));
            }
        }
        for (id, (spec, pks)) in &authorities {
            let cnt = pks.iter().filter(|k| sig_map.contains_key(k.key_id().as_str())).count();
            if cnt < spec.threshold {
                return Err(format!("genesis missing authority {id} threshold"));
            }
        }
        for (id, (spec, pks)) in &registrars {
            let cnt = pks.iter().filter(|k| sig_map.contains_key(k.key_id().as_str())).count();
            if cnt < spec.threshold {
                return Err(format!("genesis missing registrar {id} threshold"));
            }
        }
        for (id, (_, pks)) in &operators {
            if !pks.iter().any(|k| sig_map.contains_key(k.key_id().as_str())) {
                return Err(format!("genesis missing operator {id} signature"));
            }
        }

        self.network = rec.network;
        self.rekey_delay_seconds = rec.rekey_delay_seconds;
        self.authorities = authorities;
        self.registrars = registrars;
        self.operators = operators;
        self.beacon_pk = Some(beacon_pk);
        self.policies = policies;
        self.charters = charters;
        self.all_keys = resolver;
        self.reserved_keys = reserved;
        self.initialized = true;
        Ok(())
    }

    fn active_party_key(&self, full_name: &str, at: i64) -> Option<&PublicKey> {
        let p = self.parties.get(full_name)?;
        if let Some((ref pk, eff)) = p.pending_key {
            if at >= eff {
                return Some(pk);
            }
        }
        Some(&p.current_key)
    }

    fn apply_party(&mut self, ts: i64, rec: PartyRecord) -> Result<(), String> {
        if rec.network != self.network {
            return Err("party network mismatch".into());
        }
        let (reg_spec, reg_pks) = self
            .registrars
            .get(&rec.registrar)
            .ok_or("unknown registrar")?;
        let new_pk = PublicKey::from_hex(&rec.key).ok_or("invalid party key")?;
        let full_name = format!("{}/{}", rec.registrar, rec.party_id);
        let val = serde_json::to_value(&rec).map_err(|e| e.to_string())?;
        let pid = Self::record_digest_without(&val, "party", &["sig_set"])?;

        let new_kid = new_pk.key_id();
        let mut reg_ok = 0usize;
        let mut new_key_signed = false;
        let mut cur_key_signed = false;
        let existing_cur_pk = self.active_party_key(&full_name, ts).cloned();
        let mut seen = BTreeSet::new();

        for s in &rec.sig_set {
            if !seen.insert(s.key_id.clone()) {
                return Err("duplicate signer in party record".into());
            }
            if s.key_id == new_kid {
                if !s.verify(&new_pk, "osg", DOMAIN_SIG, &pid) {
                    return Err("invalid new party key signature".into());
                }
                new_key_signed = true;
            } else if let Some(ref cpk) = existing_cur_pk {
                if s.key_id == cpk.key_id() {
                    if !s.verify(cpk, "osg", DOMAIN_SIG, &pid) {
                        return Err("invalid current party key signature".into());
                    }
                    cur_key_signed = true;
                    continue;
                }
                if let Some(rpk) = reg_pks.iter().find(|k| k.key_id() == s.key_id) {
                    if !s.verify(rpk, "osg", DOMAIN_SIG, &pid) {
                        return Err("invalid registrar signature".into());
                    }
                    reg_ok += 1;
                } else {
                    return Err(format!("unauthorized party signer {}", s.key_id));
                }
            } else if let Some(rpk) = reg_pks.iter().find(|k| k.key_id() == s.key_id) {
                if !s.verify(rpk, "osg", DOMAIN_SIG, &pid) {
                    return Err("invalid registrar signature".into());
                }
                reg_ok += 1;
            } else {
                return Err(format!("unauthorized party signer {}", s.key_id));
            }
        }

        if let Some(existing) = self.parties.get_mut(&full_name) {
            // Promote any already-effective pending key so subsequent rekeys never revert it.
            if let Some((pending_pk, eff)) = existing.pending_key.clone() {
                if ts >= eff {
                    existing.current_key = pending_pk;
                    existing.pending_key = None;
                }
            }
            // Rekey existing party.
            if self.reserved_keys.contains(&new_kid) {
                return Err("party key already reserved".into());
            }
            if reg_ok < reg_spec.threshold || !new_key_signed {
                return Err("party key change requires registrar threshold and new key signature".into());
            }
            self.reserved_keys.insert(new_kid);
            self.all_keys.insert(new_pk.clone());
            if cur_key_signed {
                existing.current_key = new_pk;
                existing.pending_key = None;
            } else {
                existing.pending_key = Some((new_pk, ts.saturating_add(self.rekey_delay_seconds)));
            }
        } else {
            if self.reserved_keys.contains(&new_kid) {
                return Err("party key already reserved".into());
            }
            if reg_ok < reg_spec.threshold || !new_key_signed {
                return Err("initial party registration requires registrar threshold and party key".into());
            }
            self.reserved_keys.insert(new_kid);
            self.all_keys.insert(new_pk.clone());
            self.parties.insert(
                full_name,
                StoredParty {
                    current_key: new_pk,
                    pending_key: None,
                },
            );
        }
        Ok(())
    }

    fn verify_attached_notarization(
        &self,
        notarization: &osg_assurance::Notarization,
        policy_digest: &str,
        expected_subject_id: &str,
        expected_kind: &str,
        verified_inputs: Option<bool>,
        extra_keys: &KeyResolver,
    ) -> Result<(Option<u8>, Vec<String>), String> {
        if notarization.subject_id != expected_subject_id || notarization.subject_kind != expected_kind {
            return Err(format!(
                "notarization subject/kind mismatch: expected ({expected_subject_id}, {expected_kind})"
            ));
        }
        let policy = self
            .policies
            .get(policy_digest)
            .ok_or("assurance policy digest not found in genesis")?;
        // Combine ledger keys and caller-supplied attested hardware keys.
        let mut combined = self.all_keys.clone();
        for s in &notarization.signers {
            if combined.get(&s.key_id).is_none() {
                if let Some(pk) = extra_keys.get(&s.key_id) {
                    combined.insert(pk.clone());
                }
            }
        }
        let report = verify_notarization(notarization, policy, &combined, verified_inputs);
        if !report.policy_passed {
            return Err(format!(
                "Module 04 assurance policy failed: {}",
                report.failures.join("; ")
            ));
        }
        Ok((report.trust_level, report.accepted_measurements))
    }

    fn apply_case(
        &mut self,
        ts: i64,
        rec: CaseRecord,
        extra_keys: &KeyResolver,
    ) -> Result<(), String> {
        if self.cases.contains_key(&rec.case_id) {
            return Err(format!("duplicate case_id {}", rec.case_id));
        }
        let charter = self
            .charters
            .get(&rec.charter_id)
            .ok_or("unknown charter_id")?
            .clone();
        let party_pk = self
            .active_party_key(&rec.party, ts)
            .ok_or("unknown party")?
            .clone();
        parse_iso_date(&rec.as_of_date).map_err(|e| e.0)?;
        if !valid_sha256_id(&rec.facts_digest) || rec.fact_ids.is_empty() {
            return Err("invalid facts_digest or empty fact_ids".into());
        }
        let mut seen_fact_ids = BTreeSet::new();
        for fid in &rec.fact_ids {
            if !valid_sha256_id(fid) || !seen_fact_ids.insert(fid) {
                return Err(format!("invalid or duplicate fact_id: {fid}"));
            }
        }

        let val = serde_json::to_value(&rec).map_err(|e| e.to_string())?;
        let cid = Self::record_digest_without(&val, "case", &["sig_set"])?;
        if rec.opened_by == "party" {
            Self::verify_threshold(&[party_pk], 1, &rec.sig_set, &cid)?;
        } else {
            let lvl1_auth = &charter.levels[0].authority_id;
            if &rec.opened_by != lvl1_auth {
                return Err("only party or level-1 authority may open case".into());
            }
            let (aspec, apks) = self
                .authorities
                .get(&rec.opened_by)
                .ok_or("unknown opening authority")?;
            Self::verify_threshold(apks, aspec.threshold, &rec.sig_set, &cid)?;
        }

        if let Some(aj) = &rec.auto_judgment {
            if aj.execution_class != charter.auto_judgment.execution_class {
                return Err("auto_judgment execution_class does not match charter".into());
            }
            if !valid_sha256_id(&aj.trace_digest) {
                return Err("invalid auto_judgment trace_digest".into());
            }
            for reason in &aj.escalation_reasons {
                if !matches!(
                    reason.as_str(),
                    "ghost_unsupported"
                        | "insufficient_support_level"
                        | "contested_fork"
                        | "blocking_court_flag"
                ) {
                    return Err(format!("unknown escalation reason: {reason}"));
                }
            }
            match aj.mode.as_str() {
                "automatic" => {
                    if !charter.auto_judgment.enabled {
                        return Err("charter forbids automatic judgment".into());
                    }
                    let Some(out) = &aj.outcome else {
                        return Err("automatic judgment requires non-null outcome".into());
                    };
                    if !charter.outcomes.is_valid_outcome(out) {
                        return Err(format!("invalid automatic judgment outcome: {out}"));
                    }
                    if !aj.escalation_reasons.is_empty() {
                        return Err("automatic mode cannot carry escalation_reasons".into());
                    }
                    let Some(notarization) = &aj.notarization else {
                        return Err("automatic judgment requires Module 04 notarization".into());
                    };
                    self.verify_attached_notarization(
                        notarization,
                        &charter.assurance_policy_digest,
                        &aj.trace_digest,
                        "receipt",
                        Some(true),
                        extra_keys,
                    )?;
                }
                "escalated" => {
                    if aj.outcome.is_some() || aj.escalation_reasons.is_empty() {
                        return Err("escalated auto_judgment must have null outcome and non-empty reasons".into());
                    }
                }
                other => return Err(format!("invalid auto_judgment mode: {other}")),
            }
        }

        self.cases.insert(
            rec.case_id.clone(),
            StoredCase {
                opened_at: ts,
                rec,
                challenge: None,
                panel_commits: BTreeMap::new(),
                panel_runs: Vec::new(),
                decisions: BTreeMap::new(),
                appeals: BTreeMap::new(),
                orders: Vec::new(),
                fault_proofs: Vec::new(),
            },
        );
        Ok(())
    }

    fn apply_challenge(&mut self, ts: i64, rec: ChallengeRecord) -> Result<(), String> {
        if !matches!(
            rec.grounds.as_str(),
            "factual_dispute" | "fork_contestation" | "portal_staleness" | "execution_mismatch"
        ) {
            return Err(format!("invalid challenge grounds: {}", rec.grounds));
        }
        let status = self.status(&rec.case_id, ts)?;
        if status.stage != "dispute_window" {
            return Err(format!(
                "case {} is not in dispute_window (stage={})",
                rec.case_id, status.stage
            ));
        }
        if let Some(by) = status.dispute_by {
            if ts >= by {
                return Err("dispute window already closed".into());
            }
        }
        let party_pk = self
            .active_party_key(&status.party, ts)
            .ok_or("unknown party")?
            .clone();
        let val = serde_json::to_value(&rec).map_err(|e| e.to_string())?;
        let chid = Self::record_digest_without(&val, "challenge", &["sig"])?;
        if rec.challenger == "party" {
            Self::verify_threshold(&[party_pk], 1, std::slice::from_ref(&rec.sig), &chid)?;
        } else if let Some((aspec, apks)) = self.authorities.get(&rec.challenger) {
            if aspec.threshold > 1 {
                return Err("multi-signature authority cannot file single-sig challenge".into());
            }
            Self::verify_threshold(apks, aspec.threshold, std::slice::from_ref(&rec.sig), &chid)?;
        } else {
            return Err(format!("unknown challenger {}", rec.challenger));
        }
        let stored = self.cases.get_mut(&rec.case_id).ok_or("case disappeared")?;
        if stored.challenge.is_some() {
            return Err("case already challenged".into());
        }
        stored.challenge = Some((ts, rec));
        Ok(())
    }

    fn apply_beacon(&mut self, ts: i64, rec: BeaconRoundRecord) -> Result<(), String> {
        if rec.network != self.network {
            return Err("beacon network mismatch".into());
        }
        if rec.value.len() != 64 || !rec.value.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return Err("beacon value must be 64 lowercase hex".into());
        }
        if let Some((_, last_round, _)) = self.beacons.last() {
            if rec.round <= *last_round {
                return Err("beacon round must strictly increase".into());
            }
        }
        let bpk = self.beacon_pk.as_ref().ok_or("no genesis beacon")?;
        let val = serde_json::to_value(&rec).map_err(|e| e.to_string())?;
        let bid = Self::record_digest_without(&val, "beacon", &["sig"])?;
        if !rec.sig.verify(bpk, "osg", DOMAIN_SIG, &bid) {
            return Err("invalid beacon signature".into());
        }
        self.beacons.push((ts, rec.round, rec.value));
        Ok(())
    }

    fn apply_model_manifest(
        &mut self,
        rec: ModelManifest,
        extra_keys: &KeyResolver,
    ) -> Result<(), String> {
        if self.model_manifests.contains_key(&rec.manifest_id) {
            return Err(format!("duplicate model manifest {}", rec.manifest_id));
        }
        let mut combined = self.all_keys.clone();
        for s in &rec.sig_set {
            if combined.get(&s.key_id).is_none() {
                if let Some(pk) = extra_keys.get(&s.key_id) {
                    combined.insert(pk.clone());
                }
            }
        }
        let rep = verify_model_manifest(&rec, &combined, &[]);
        if !rep.valid {
            return Err(format!(
                "invalid model manifest: {}",
                rep.errors.join("; ")
            ));
        }
        self.model_manifests.insert(rec.manifest_id.clone(), rec);
        Ok(())
    }

    fn apply_inference_proof(
        &mut self,
        ts: i64,
        rec: InferenceProof,
        extra_keys: &KeyResolver,
    ) -> Result<(), String> {
        if self.inference_proofs.contains_key(&rec.proof_id) {
            return Err(format!("duplicate inference proof {}", rec.proof_id));
        }
        let Some(manifest) = self.model_manifests.get(&rec.model_manifest_id).cloned() else {
            return Err(format!(
                "unknown model_manifest_id {}",
                rec.model_manifest_id
            ));
        };
        let policy = self
            .policies
            .values()
            .next()
            .ok_or("no assurance policy registered in genesis")?
            .clone();
        let mut combined = self.all_keys.clone();
        for s in rec
            .notarization
            .signers
            .iter()
            .chain(std::iter::once(&rec.sig))
            .chain(manifest.sig_set.iter())
        {
            if combined.get(&s.key_id).is_none() {
                if let Some(pk) = extra_keys.get(&s.key_id) {
                    combined.insert(pk.clone());
                }
            }
        }
        let rep = verify_inference_proof(&rec, &manifest, &policy, &combined);
        if !rep.valid {
            let reason = rep.errors.join("; ");
            if let Ok(fp) = build_fault_proof(
                "weight_mismatch",
                &rec.sig.key_id,
                None,
                None,
                vec![rec.proof_id.clone(), manifest.manifest_id.clone()],
                true,
                Some(RewardClaim {
                    beneficiary: "challenger_pool".into(),
                    share_bp: 5000,
                    bond_sink_ref: "rito:bond_sink".into(),
                }),
                ts,
            ) {
                self.global_fault_proofs.push((ts, fp));
            }
            return Err(format!("invalid inference proof: {reason}"));
        }
        self.inference_proofs.insert(rec.proof_id.clone(), rec);
        Ok(())
    }

    fn apply_panel_commit(&mut self, ts: i64, rec: PanelCommitRecord) -> Result<(), String> {
        let status = self.status(&rec.case_id, ts)?;
        if status.stage != "awaiting_decision" || status.level != rec.level {
            return Err(format!(
                "case {} not awaiting decision at level {}",
                rec.case_id, rec.level
            ));
        }
        let charter = self.charters[&status.charter_id].clone();
        let lvl = &charter.levels[rec.level - 1];
        let jp = lvl
            .judgment_panel
            .as_ref()
            .ok_or("level does not configure judgment_panel")?;
        if !jp.commit_reveal_required {
            return Err("level judgment_panel does not enable commit_reveal_required".into());
        }
        let jv = status
            .judgments
            .iter()
            .find(|j| j.level == rec.level)
            .ok_or("missing judgment state")?;
        if jv.panel.is_empty() {
            return Err("beacon panel not yet drawn".into());
        }
        if !jv.panel.iter().any(|op| op == &rec.operator_id) {
            return Err(format!("operator {} not drawn for panel", rec.operator_id));
        }
        let commit_by = jv.commit_by.ok_or("missing commit_by deadline")?;
        if ts >= commit_by {
            return Err("panel commit submitted at or after commit_by deadline".into());
        }
        if !valid_sha256_id(&rec.commit_digest) {
            return Err("invalid commit_digest".into());
        }
        let (_, op_pks) = self
            .operators
            .get(&rec.operator_id)
            .ok_or("unknown operator")?;
        let val = serde_json::to_value(&rec).map_err(|e| e.to_string())?;
        let cid = Self::record_digest_without(&val, "panel-commit-record", &["sig"])?;
        Self::verify_threshold(op_pks, 1, std::slice::from_ref(&rec.sig), &cid)?;

        let stored_mut = self.cases.get_mut(&rec.case_id).ok_or("case disappeared")?;
        let key = (rec.level, rec.operator_id.clone());
        if let Some((_, existing)) = stored_mut.panel_commits.get(&key) {
            if existing.commit_digest != rec.commit_digest {
                if let Ok(fp) = build_fault_proof(
                    "equivocation",
                    &rec.operator_id,
                    Some(rec.case_id.clone()),
                    Some(rec.level),
                    vec![existing.commit_digest.clone(), rec.commit_digest.clone()],
                    true,
                    Some(RewardClaim {
                        beneficiary: "challenger_pool".into(),
                        share_bp: 5000,
                        bond_sink_ref: "rito:bond_sink".into(),
                    }),
                    ts,
                ) {
                    stored_mut.fault_proofs.push((ts, fp));
                }
                return Err("operator equivocated with conflicting panel commit".into());
            }
            return Err("operator already committed for this level".into());
        }
        stored_mut.panel_commits.insert(key, (ts, rec));
        Ok(())
    }

    fn draw_panel(
        &self,
        charter: &Charter,
        case_id: &str,
        level: usize,
        level_start: i64,
        panel_size: usize,
    ) -> Vec<String> {
        let Some((_, _, beacon_val)) = self.beacons.iter().find(|(bt, _, _)| *bt > level_start) else {
            return Vec::new();
        };
        draw_diverse_panel(
            &self.operators,
            case_id,
            level,
            beacon_val,
            panel_size,
            charter.separation_policy.as_ref(),
        )
        .unwrap_or_default()
    }

    fn apply_panel_run(
        &mut self,
        ts: i64,
        rec: PanelRunRecord,
        extra_keys: &KeyResolver,
    ) -> Result<(), String> {
        let status = self.status(&rec.case_id, ts)?;
        if status.stage != "awaiting_decision" || status.level != rec.level {
            return Err(format!(
                "case {} not awaiting decision at level {}",
                rec.case_id, rec.level
            ));
        }
        let charter = self.charters[&status.charter_id].clone();
        let lvl = &charter.levels[rec.level - 1];
        let jp = lvl
            .judgment_panel
            .as_ref()
            .ok_or("level does not configure judgment_panel")?;
        let jv = status
            .judgments
            .iter()
            .find(|j| j.level == rec.level)
            .ok_or("missing judgment state")?;
        if jv.panel.is_empty() {
            return Err("beacon panel not yet drawn".into());
        }
        if !jv.panel.iter().any(|op| op == &rec.operator_id) {
            return Err(format!("operator {} not drawn for panel", rec.operator_id));
        }
        if ts >= jv.run_by {
            return Err("panel run submitted after run_by deadline".into());
        }
        let stored = self.cases.get(&rec.case_id).ok_or("unknown case")?;
        if rec.input_digest != stored.rec.facts_digest {
            return Err("panel run input_digest != case facts_digest".into());
        }
        if let Some((_, existing_run, _, _)) = stored
            .panel_runs
            .iter()
            .find(|(_, r, _, _)| r.level == rec.level && r.operator_id == rec.operator_id)
        {
            let existing_val = serde_json::to_value(existing_run).map_err(|e| e.to_string())?;
            let new_val = serde_json::to_value(&rec).map_err(|e| e.to_string())?;
            let existing_d = Self::record_digest_without(&existing_val, "panel-run", &["sig", "notarization"])?;
            let new_d = Self::record_digest_without(&new_val, "panel-run", &["sig", "notarization"])?;
            if existing_d != new_d {
                let (_, op_pks) = self
                    .operators
                    .get(&rec.operator_id)
                    .ok_or("unknown operator")?;
                if Self::verify_threshold(op_pks, 1, std::slice::from_ref(&rec.sig), &new_d).is_ok() {
                    if let Ok(fp) = build_fault_proof(
                        "equivocation",
                        &rec.operator_id,
                        Some(rec.case_id.clone()),
                        Some(rec.level),
                        vec![existing_d, new_d],
                        true,
                        Some(RewardClaim {
                            beneficiary: "challenger_pool".into(),
                            share_bp: 5000,
                            bond_sink_ref: "rito:bond_sink".into(),
                        }),
                        ts,
                    ) {
                        if let Some(sm) = self.cases.get_mut(&rec.case_id) {
                            sm.fault_proofs.push((ts, fp));
                        }
                    }
                }
                return Err("operator equivocated with conflicting panel run".into());
            }
            return Err("operator already submitted panel run for this level".into());
        }

        // Enforce commit-reveal anti-corruption window and commitment binding.
        if jp.commit_reveal_required {
            let commit_by = jv.commit_by.ok_or("missing commit_by")?;
            let all_committed = jv.commits.len() == jv.panel.len();
            if ts < commit_by && !all_committed {
                return Err("reveal submitted before commit window closed and before all drawn operators committed".into());
            }
            let Some((_, commit_rec)) = stored
                .panel_commits
                .get(&(rec.level, rec.operator_id.clone()))
                .cloned()
            else {
                return Err("operator has no accepted panel commit for this level".into());
            };
            let Some(salt) = rec.salt.as_deref() else {
                return Err("commit-reveal panel run requires salt".into());
            };
            let expected_commit = compute_panel_commit_digest(
                &rec.case_id,
                rec.level,
                &rec.operator_id,
                salt,
                &rec.runs,
            )?;
            if expected_commit != commit_rec.commit_digest {
                if let Ok(fp) = build_fault_proof(
                    "equivocation",
                    &rec.operator_id,
                    Some(rec.case_id.clone()),
                    Some(rec.level),
                    vec![commit_rec.commit_digest.clone(), expected_commit],
                    true,
                    Some(RewardClaim {
                        beneficiary: "challenger_pool".into(),
                        share_bp: 5000,
                        bond_sink_ref: "rito:bond_sink".into(),
                    }),
                    ts,
                ) {
                    if let Some(sm) = self.cases.get_mut(&rec.case_id) {
                        sm.fault_proofs.push((ts, fp));
                    }
                }
                return Err("panel run reveal does not match prior commit_digest".into());
            }
        }

        // Bind any referenced `osg.inference-proof/1` records against pinned model manifests.
        for pid in &rec.inference_proof_ids {
            let Some(ip) = self.inference_proofs.get(pid) else {
                return Err(format!("unregistered inference_proof_id {pid}"));
            };
            if ip.input_digest != rec.input_digest {
                return Err(format!("inference_proof {pid} input_digest mismatch"));
            }
        }

        // Verify exact model set & pinned model digests.
        if rec.runs.len() != jp.models.len() {
            return Err("panel run must cover every model in charter exactly once".into());
        }
        let mut seen_models = BTreeSet::new();
        for item in &rec.runs {
            if !seen_models.insert(&item.model_id) {
                return Err("duplicate model in panel run".into());
            }
            let Some(pinned) = jp.models.iter().find(|m| m.id == item.model_id) else {
                return Err(format!("unknown model {} in panel run", item.model_id));
            };
            if item.model_digest != pinned.digest {
                return Err(format!("model_digest mismatch for {}", item.model_id));
            }
            if !charter.outcomes.is_valid_outcome(&item.outcome) {
                return Err(format!("invalid run outcome: {}", item.outcome));
            }
            if !valid_sha256_id(&item.reasons_digest) {
                return Err(format!("invalid reasons_digest for {}", item.model_id));
            }
        }

        // Verify operator signature.
        let (_, op_pks) = self
            .operators
            .get(&rec.operator_id)
            .ok_or("unknown operator")?;
        let val = serde_json::to_value(&rec).map_err(|e| e.to_string())?;
        let run_id = Self::record_digest_without(&val, "panel-run", &["sig", "notarization"])?;
        Self::verify_threshold(op_pks, 1, std::slice::from_ref(&rec.sig), &run_id)?;

        // Enforce Module 04 all-the-way-down attestation on the panel run.
        let (trust_level, accepted_measurements) = if jp.require_run_attestation {
            self.verify_attached_notarization(
                &rec.notarization,
                &charter.assurance_policy_digest,
                &run_id,
                "panel_run",
                Some(true),
                extra_keys,
            )?
        } else {
            (None, Vec::new())
        };

        let stored_mut = self.cases.get_mut(&rec.case_id).ok_or("case disappeared")?;
        stored_mut
            .panel_runs
            .push((ts, rec, trust_level, accepted_measurements));
        Ok(())
    }

    fn apply_decision(
        &mut self,
        ts: i64,
        rec: DecisionRecord,
        extra_keys: &KeyResolver,
    ) -> Result<(), String> {
        let status = self.status(&rec.case_id, ts)?;
        if status.stage != "awaiting_decision" || status.level != rec.level {
            return Err(format!(
                "case {} not awaiting decision at level {}",
                rec.case_id, rec.level
            ));
        }
        if let Some(by) = status.decide_by {
            if ts >= by {
                return Err("decision submitted at or after decide_by".into());
            }
        }
        let charter = self.charters[&status.charter_id].clone();
        let lvl = &charter.levels[rec.level - 1];
        if !charter.outcomes.is_valid_outcome(&rec.outcome) {
            return Err(format!("invalid decision outcome: {}", rec.outcome));
        }
        if rec.reasons.trim().is_empty() {
            return Err("decision reasons cannot be empty".into());
        }

        // Check judgment panel completion & mandatory argued deviation.
        if lvl.judgment_panel.is_some() {
            let jv = status
                .judgments
                .iter()
                .find(|j| j.level == rec.level)
                .ok_or("missing judgment state")?;
            if jv.state == "open" {
                return Err("cannot decide while judgment panel is still open".into());
            }
            if let Some(agg) = &jv.aggregate {
                let departs = agg == "split" || !charter.outcomes.outcomes_equal(agg, &rec.outcome);
                if departs {
                    let has_reasons = rec
                        .deviation
                        .as_ref()
                        .map(|d| !d.reasons.trim().is_empty())
                        .unwrap_or(false);
                    if !has_reasons {
                        return Err(format!(
                            "decision '{}' departs from panel aggregate '{}' and requires non-empty deviation.reasons",
                            rec.outcome, agg
                        ));
                    }
                } else if rec.deviation.is_some() {
                    return Err("decision matching panel aggregate must omit deviation".into());
                }
            } else if rec.deviation.is_some() {
                return Err("decision with no panel aggregate must omit deviation".into());
            }
        } else if rec.deviation.is_some() {
            return Err("level without judgment_panel must omit deviation".into());
        }

        let (aspec, apks) = self
            .authorities
            .get(&lvl.authority_id)
            .ok_or("unknown level authority")?;
        let val = serde_json::to_value(&rec).map_err(|e| e.to_string())?;
        let dec_id = Self::record_digest_without(&val, "decision", &["sig_set", "notarization"])?;
        Self::verify_threshold(apks, aspec.threshold, &rec.sig_set, &dec_id)?;

        if let Some(notarization) = &rec.notarization {
            self.verify_attached_notarization(
                notarization,
                &charter.assurance_policy_digest,
                &dec_id,
                "decision",
                Some(true),
                extra_keys,
            )?;
        }

        let stored = self.cases.get_mut(&rec.case_id).ok_or("case disappeared")?;
        if stored.decisions.contains_key(&rec.level) {
            return Err("level already decided".into());
        }
        stored.decisions.insert(rec.level, (ts, rec));
        Ok(())
    }

    fn apply_appeal(&mut self, ts: i64, rec: AppealRecord) -> Result<(), String> {
        let status = self.status(&rec.case_id, ts)?;
        if status.stage != "awaiting_appeal" || status.level != rec.from_level {
            return Err(format!(
                "case {} not awaiting appeal from level {}",
                rec.case_id, rec.from_level
            ));
        }
        if let Some(by) = status.appeal_by {
            if ts >= by {
                return Err("appeal window already closed".into());
            }
        }
        if rec.grounds.trim().is_empty() {
            return Err("appeal grounds cannot be empty".into());
        }
        let party_pk = self
            .active_party_key(&status.party, ts)
            .ok_or("unknown party")?
            .clone();
        let val = serde_json::to_value(&rec).map_err(|e| e.to_string())?;
        let aid = Self::record_digest_without(&val, "appeal", &["sig"])?;
        Self::verify_threshold(&[party_pk], 1, std::slice::from_ref(&rec.sig), &aid)?;

        let stored = self.cases.get_mut(&rec.case_id).ok_or("case disappeared")?;
        if stored.appeals.contains_key(&rec.from_level) {
            return Err("level already appealed".into());
        }
        stored.appeals.insert(rec.from_level, (ts, rec));
        Ok(())
    }

    fn apply_court_order(
        &mut self,
        ts: i64,
        rec: CourtOrderRecord,
        extra_keys: &KeyResolver,
    ) -> Result<(), String> {
        let stored = self.cases.get(&rec.case_id).ok_or("unknown case_id")?;
        let charter = self.charters[&stored.rec.charter_id].clone();
        if rec.level == 0 || rec.level > charter.levels.len() {
            return Err("court order level out of range".into());
        }
        let lvl = &charter.levels[rec.level - 1];
        if lvl.authority_id != rec.authority_id {
            return Err("court order authority does not match charter level".into());
        }
        if !stored.decisions.contains_key(&rec.level) {
            return Err("court order requires a recorded decision at this level".into());
        }
        match rec.order_kind.as_str() {
            "court_flag" => {
                if !lvl.can_emit_court_flag {
                    return Err("level authority is not empowered to emit court_flag".into());
                }
                if rec.court_flag.is_none() || rec.closure.is_some() {
                    return Err("court_flag order must supply court_flag and omit closure".into());
                }
                let cf = rec.court_flag.as_ref().unwrap();
                canonical_json(cf).map_err(|e| e.0)?;
                let obj = cf.as_object().ok_or("court_flag must be an object")?;
                for req in ["object", "effect", "scope", "interval", "case", "source"] {
                    if !obj.contains_key(req) {
                        return Err(format!("court_flag missing required field {req}"));
                    }
                }
                for key in obj.keys() {
                    if !matches!(
                        key.as_str(),
                        "object" | "effect" | "scope" | "interval" | "case" | "source" | "provisions" | "fork_id"
                    ) {
                        return Err(format!("unknown court_flag field: {key}"));
                    }
                }
                let eff = obj.get("effect").and_then(Value::as_str).ok_or("court_flag effect must be string")?;
                if !matches!(eff, "pending" | "suspension" | "upheld" | "struck_down" | "modified") {
                    return Err(format!("invalid court_flag effect: {eff}"));
                }
                if obj.get("case").and_then(Value::as_str) != Some(rec.case_id.as_str()) {
                    return Err("court_flag case must match order case_id".into());
                }
                let interval = obj.get("interval").and_then(Value::as_object).ok_or("court_flag interval must be object")?;
                let start_opt = match interval.get("start") {
                    Some(Value::Null) => None,
                    Some(Value::String(s)) => Some(parse_iso_date(s).map_err(|e| e.0)?),
                    _ => return Err("invalid court_flag interval.start".into()),
                };
                let end_opt = match interval.get("end") {
                    Some(Value::Null) => None,
                    Some(Value::String(s)) => Some(parse_iso_date(s).map_err(|e| e.0)?),
                    _ => return Err("invalid court_flag interval.end".into()),
                };
                if let (Some(s), Some(e)) = (start_opt, end_opt) {
                    if e < s {
                        return Err("court_flag interval.end precedes start".into());
                    }
                }
            }
            "closure" => {
                if !lvl.can_close_fork {
                    return Err("level authority is not empowered to close forks".into());
                }
                if rec.closure.is_none() || rec.court_flag.is_some() || rec.fork_id.is_none() {
                    return Err("closure order must supply fork_id and closure and omit court_flag".into());
                }
                let cl = rec.closure.as_ref().unwrap();
                canonical_json(cl).map_err(|e| e.0)?;
                let obj = cl.as_object().ok_or("closure must be an object")?;
                for req in ["operation", "act", "author", "scope", "valid_from", "source"] {
                    if !obj.contains_key(req) {
                        return Err(format!("closure missing required field {req}"));
                    }
                }
                for key in obj.keys() {
                    if !matches!(
                        key.as_str(),
                        "operation" | "act" | "author" | "scope" | "valid_from" | "effect_start" | "source" | "target_branch"
                    ) {
                        return Err(format!("unknown closure field: {key}"));
                    }
                }
                let op = obj.get("operation").and_then(Value::as_str).ok_or("closure operation must be string")?;
                if !matches!(op, "prune" | "resolve") {
                    return Err(format!("invalid closure operation: {op}"));
                }
                let scope = obj.get("scope").and_then(Value::as_str).ok_or("closure scope must be string")?;
                if !matches!(scope, "everyone" | "one party" | "one_party") {
                    return Err(format!("invalid closure scope: {scope}"));
                }
                match obj.get("valid_from") {
                    Some(Value::Null) => {}
                    Some(Value::String(s)) => {
                        parse_iso_date(s).map_err(|e| e.0)?;
                    }
                    _ => return Err("invalid closure valid_from".into()),
                }
                if let Some(es) = obj.get("effect_start") {
                    match es {
                        Value::Null => {}
                        Value::String(s) => {
                            parse_iso_date(s).map_err(|e| e.0)?;
                        }
                        _ => return Err("invalid closure effect_start".into()),
                    }
                }
                if op == "resolve"
                    && obj
                        .get("target_branch")
                        .and_then(Value::as_str)
                        .map(|s| s.is_empty())
                        .unwrap_or(true)
                {
                    return Err("closure with operation=resolve requires non-empty target_branch".into());
                }
            }
            other => return Err(format!("invalid order_kind: {other}")),
        }

        let (aspec, apks) = self
            .authorities
            .get(&rec.authority_id)
            .ok_or("unknown authority")?;
        let val = serde_json::to_value(&rec).map_err(|e| e.to_string())?;
        let oid = Self::record_digest_without(&val, "court-order", &["sig_set", "notarization"])?;
        Self::verify_threshold(apks, aspec.threshold, &rec.sig_set, &oid)?;

        let (trust_level, _) = self.verify_attached_notarization(
            &rec.notarization,
            &charter.assurance_policy_digest,
            &oid,
            "court_order",
            Some(true),
            extra_keys,
        )?;

        let stored_mut = self.cases.get_mut(&rec.case_id).ok_or("case disappeared")?;
        if stored_mut.orders.iter().any(|(_, o, _)| o.order_id == rec.order_id) {
            return Err("duplicate court order_id".into());
        }
        stored_mut.orders.push((ts, rec, trust_level));
        Ok(())
    }

    fn compute_judgment(
        &self,
        stored: &StoredCase,
        charter: &Charter,
        level: usize,
        level_start: i64,
        eval_t: i64,
    ) -> JudgmentView {
        let lvl = &charter.levels[level - 1];
        let jp = lvl.judgment_panel.as_ref().expect("panel configured");
        let run_by = level_start.saturating_add(jp.run_within_seconds);
        let commit_by = jp
            .commit_reveal_required
            .then(|| level_start.saturating_add(jp.commit_within_seconds.unwrap_or(0)));
        let panel = self.draw_panel(charter, &stored.rec.case_id, level, level_start, jp.panel_size);
        let commits: Vec<String> = panel
            .iter()
            .filter(|op| {
                stored
                    .panel_commits
                    .get(&(level, (*op).clone()))
                    .map(|(ct, _)| *ct <= eval_t)
                    .unwrap_or(false)
            })
            .cloned()
            .collect();

        let matching: Vec<&(i64, PanelRunRecord, Option<u8>, Vec<String>)> = stored
            .panel_runs
            .iter()
            .filter(|(rt, r, _, _)| r.level == level && *rt <= eval_t)
            .collect();

        let ran_ops: BTreeSet<&str> = matching.iter().map(|(_, r, _, _)| r.operator_id.as_str()).collect();
        let all_ran = !panel.is_empty() && ran_ops.len() == panel.len();
        let state = if all_ran || (eval_t >= run_by && ran_ops.len() >= jp.quorum) {
            "complete"
        } else if eval_t >= run_by {
            "failed"
        } else {
            "open"
        };

        let absent: Vec<String> = if state != "open" {
            panel
                .iter()
                .filter(|op| !ran_ops.contains(op.as_str()))
                .cloned()
                .collect()
        } else {
            Vec::new()
        };

        let mut flat_runs: Vec<FlatRun<'_>> = Vec::new();
        for (_, pr, tl, meas) in &matching {
            for item in &pr.runs {
                flat_runs.push(FlatRun {
                    operator: pr.operator_id.as_str(),
                    model_id: item.model_id.as_str(),
                    model_digest: item.model_digest.as_str(),
                    outcome: item.outcome.as_str(),
                    trust_level: *tl,
                    measurements: meas.clone(),
                });
            }
        }
        flat_runs.sort_by(|a, b| a.operator.cmp(b.operator).then_with(|| a.model_id.cmp(b.model_id)));

        let aggregate = if state != "open" && !flat_runs.is_empty() {
            Some(aggregate_outcomes(&jp.aggregation, &flat_runs))
        } else {
            None
        };

        let runs_view = flat_runs
            .into_iter()
            .map(|r| {
                let (differs, outside_tolerance) = match &aggregate {
                    Some(agg) if jp.aggregation == "median" => {
                        let out_tol = jp.tolerance_bp.and_then(|tol| {
                            let ov = parse_scaled_decimal(r.outcome)?;
                            let mv = parse_scaled_decimal(agg)?;
                            let dist = ov.abs_diff(mv);
                            if mv == 0 {
                                Some(dist > 0)
                            } else {
                                Some(dist.saturating_mul(10_000) > u128::from(tol).saturating_mul(mv.unsigned_abs()))
                            }
                        });
                        (Some(!charter.outcomes.outcomes_equal(r.outcome, agg)), out_tol)
                    }
                    Some(agg) => (Some(agg == "split" || r.outcome != agg), None),
                    None => (None, None),
                };
                PanelRunView {
                    operator_id: r.operator.to_string(),
                    model_id: r.model_id.to_string(),
                    model_digest: r.model_digest.to_string(),
                    outcome: r.outcome.to_string(),
                    differs,
                    outside_tolerance,
                    trust_level: r.trust_level,
                    accepted_measurements: r.measurements,
                }
            })
            .collect();

        JudgmentView {
            level,
            aggregation: jp.aggregation.clone(),
            panel,
            commit_by,
            commits,
            run_by,
            state: state.to_string(),
            runs: runs_view,
            absent,
            aggregate,
        }
    }

    /// Deterministically derive full case status at query time `t`.
    pub fn status(&self, case_id: &str, t: i64) -> Result<CaseStatus, String> {
        let stored = self.cases.get(case_id).ok_or("unknown case_id")?;
        if t < stored.opened_at {
            return Err("query time precedes case opening".into());
        }
        let charter = &self.charters[&stored.rec.charter_id];
        let as_of = self.last_time.unwrap_or(stored.opened_at);
        let settled = as_of > t;

        let mut limitations: Vec<String> = MANDATORY_LIMITATIONS.iter().map(|s| (*s).to_string()).collect();
        limitations.extend(DECISIONS_LIMITATIONS.iter().map(|s| (*s).to_string()));

        let collect_faults = |judgments: &[JudgmentView]| -> Vec<FaultProof> {
            let mut out: Vec<FaultProof> = stored
                .fault_proofs
                .iter()
                .filter(|(ft, _)| *ft <= t)
                .map(|(_, fp)| fp.clone())
                .collect();
            for jv in judgments {
                if t >= jv.run_by {
                    for op in &jv.absent {
                        let committed = jv.commits.contains(op);
                        let kind = if committed {
                            "non_reveal"
                        } else {
                            "liveness_omission"
                        };
                        let ev = if let Some((_, cr)) = stored.panel_commits.get(&(jv.level, op.clone())) {
                            vec![cr.commit_digest.clone()]
                        } else {
                            vec![stored.rec.facts_digest.clone()]
                        };
                        if let Ok(fp) = build_fault_proof(
                            kind,
                            op,
                            Some(stored.rec.case_id.clone()),
                            Some(jv.level),
                            ev,
                            true,
                            Some(RewardClaim {
                                beneficiary: "rito_bond_sink".into(),
                                share_bp: 10000,
                                bond_sink_ref: "rito:bond_sink".into(),
                            }),
                            jv.run_by,
                        ) {
                            if !out.iter().any(|x| x.proof_id == fp.proof_id) {
                                out.push(fp);
                            }
                        }
                    }
                }
            }
            out
        };

        let emitted_orders: Vec<EmittedCourtOrder> = stored
            .orders
            .iter()
            .filter(|(ot, _, _)| *ot <= t)
            .map(|(_, o, tl)| {
                let closes_globally = o.order_kind == "closure"
                    && o.closure
                        .as_ref()
                        .and_then(|c| c.get("scope"))
                        .and_then(Value::as_str)
                        == Some("everyone");
                EmittedCourtOrder {
                    order_id: o.order_id.clone(),
                    level: o.level,
                    authority_id: o.authority_id.clone(),
                    order_kind: o.order_kind.clone(),
                    fork_id: o.fork_id.clone(),
                    closes_globally,
                    court_flag: o.court_flag.clone(),
                    closure: o.closure.clone(),
                    trust_level: *tl,
                }
            })
            .collect();

        // Phase 1: Automatic Judgment & Bounded Dispute Window.
        let mut current_level: usize = 1;
        let mut level_start: i64 = stored.opened_at;
        let mut latest_outcome: Option<String> = None;

        if let Some(aj) = &stored.rec.auto_judgment {
            if aj.mode == "automatic" {
                let dispute_by = stored
                    .opened_at
                    .saturating_add(charter.auto_judgment.dispute_window_seconds);
                let active_challenge = stored.challenge.as_ref().filter(|(ct, _)| *ct <= t && *ct < dispute_by);
                if let Some((ct, _)) = active_challenge {
                    latest_outcome = aj.outcome.clone();
                    current_level = charter.auto_judgment.escalation_level;
                    level_start = *ct;
                } else if t < dispute_by {
                    return Ok(CaseStatus {
                        case_id: case_id.to_string(),
                        charter_id: charter.charter_id.clone(),
                        party: stored.rec.party.clone(),
                        at: t,
                        as_of,
                        settled,
                        stage: "dispute_window".to_string(),
                        finality_mode: None,
                        level: 0,
                        final_reached: false,
                        dispute_by: Some(dispute_by),
                        decide_by: None,
                        appeal_by: None,
                        outcome: aj.outcome.clone(),
                        history: Vec::new(),
                        judgments: Vec::new(),
                        deviations: Vec::new(),
                        court_orders: emitted_orders,
                        fault_proofs: collect_faults(&[]),
                        limitations,
                    });
                } else {
                    return Ok(CaseStatus {
                        case_id: case_id.to_string(),
                        charter_id: charter.charter_id.clone(),
                        party: stored.rec.party.clone(),
                        at: t,
                        as_of,
                        settled,
                        stage: "final".to_string(),
                        finality_mode: Some("automatic".to_string()),
                        level: 0,
                        final_reached: true,
                        dispute_by: Some(dispute_by),
                        decide_by: None,
                        appeal_by: None,
                        outcome: aj.outcome.clone(),
                        history: Vec::new(),
                        judgments: Vec::new(),
                        deviations: Vec::new(),
                        court_orders: emitted_orders,
                        fault_proofs: collect_faults(&[]),
                        limitations,
                    });
                }
            } else {
                // Escalated immediately from automatic judgment gate.
                current_level = charter.auto_judgment.escalation_level;
                level_start = stored.opened_at;
            }
        }

        // Phase 2: Multi-Level Administrative / Tribunal / Court Walk.
        let mut history = Vec::new();
        let mut judgments = Vec::new();
        let mut deviations = Vec::new();
        let last_level = charter.levels.len();

        loop {
            let lvl = &charter.levels[current_level - 1];
            let decide_by = level_start.saturating_add(lvl.decide_within_seconds);
            let explicit_dec = stored
                .decisions
                .get(&current_level)
                .filter(|(dt, _)| *dt <= t && *dt < decide_by);

            let (decided_at, decided_outcome, silence_tag, explicit_deviation) =
                if let Some((dt, drec)) = explicit_dec {
                    (Some(*dt), Some(drec.outcome.clone()), None, drec.deviation.clone())
                } else if t >= decide_by {
                    match &lvl.on_silence {
                        SilenceRule::Keyword(k) if k == "escalate" => {
                            if lvl.judgment_panel.is_some() {
                                judgments.push(self.compute_judgment(
                                    stored,
                                    charter,
                                    current_level,
                                    level_start,
                                    decide_by,
                                ));
                            }
                            history.push(LevelHistoryItem {
                                level: current_level,
                                started: level_start,
                                decided: None,
                                outcome: None,
                                silence: Some("escalate".into()),
                                judgment: None,
                                appealed: None,
                            });
                            current_level += 1;
                            level_start = decide_by;
                            continue;
                        }
                        SilenceRule::Keyword(k) if k == "upheld" => {
                            let upheld_val = latest_outcome
                                .clone()
                                .ok_or("on_silence=upheld reached with no prior outcome")?;
                            (Some(decide_by), Some(upheld_val), Some("upheld".into()), None)
                        }
                        SilenceRule::Outcome { outcome } => {
                            (Some(decide_by), Some(outcome.clone()), Some(outcome.clone()), None)
                        }
                        _ => return Err("invalid on_silence rule".into()),
                    }
                } else {
                    if lvl.judgment_panel.is_some() {
                        judgments.push(self.compute_judgment(
                            stored,
                            charter,
                            current_level,
                            level_start,
                            t,
                        ));
                    }
                    let fault_proofs = collect_faults(&judgments);
                    return Ok(CaseStatus {
                        case_id: case_id.to_string(),
                        charter_id: charter.charter_id.clone(),
                        party: stored.rec.party.clone(),
                        at: t,
                        as_of,
                        settled,
                        stage: "awaiting_decision".to_string(),
                        finality_mode: None,
                        level: current_level,
                        final_reached: false,
                        dispute_by: None,
                        decide_by: Some(decide_by),
                        appeal_by: None,
                        outcome: latest_outcome,
                        history,
                        judgments,
                        deviations,
                        court_orders: emitted_orders,
                        fault_proofs,
                        limitations,
                    });
                };

            let dec_time = decided_at.unwrap();
            let dec_out = decided_outcome.unwrap();

            let mut j_failed = None;
            if lvl.judgment_panel.is_some() {
                let jv = self.compute_judgment(stored, charter, current_level, level_start, dec_time);
                if jv.state == "failed" {
                    j_failed = Some("failed".to_string());
                }
                if let Some(agg) = &jv.aggregate {
                    let departs = agg == "split" || !charter.outcomes.outcomes_equal(agg, &dec_out);
                    if departs {
                        if silence_tag.is_some() {
                            deviations.push(DeviationView {
                                level: current_level,
                                by: "silence".into(),
                                aggregate: agg.clone(),
                                outcome: dec_out.clone(),
                                reasons: None,
                            });
                        } else {
                            deviations.push(DeviationView {
                                level: current_level,
                                by: "decision".into(),
                                aggregate: agg.clone(),
                                outcome: dec_out.clone(),
                                reasons: explicit_deviation.map(|d| d.reasons),
                            });
                        }
                    }
                }
                judgments.push(jv);
            }

            latest_outcome = Some(dec_out.clone());

            if current_level == last_level {
                history.push(LevelHistoryItem {
                    level: current_level,
                    started: level_start,
                    decided: Some(dec_time),
                    outcome: Some(dec_out),
                    silence: silence_tag,
                    judgment: j_failed,
                    appealed: None,
                });
                let fault_proofs = collect_faults(&judgments);
                return Ok(CaseStatus {
                    case_id: case_id.to_string(),
                    charter_id: charter.charter_id.clone(),
                    party: stored.rec.party.clone(),
                    at: t,
                    as_of,
                    settled,
                    stage: "final".to_string(),
                    finality_mode: Some("adjudicated".to_string()),
                    level: current_level,
                    final_reached: true,
                    dispute_by: None,
                    decide_by: None,
                    appeal_by: None,
                    outcome: latest_outcome,
                    history,
                    judgments,
                    deviations,
                    court_orders: emitted_orders,
                    fault_proofs,
                    limitations,
                });
            }

            let appeal_by = dec_time.saturating_add(lvl.appeal_within_seconds.unwrap_or(0));
            let active_appeal = stored
                .appeals
                .get(&current_level)
                .filter(|(at_a, _)| *at_a <= t && *at_a < appeal_by);

            if let Some((at_a, _)) = active_appeal {
                history.push(LevelHistoryItem {
                    level: current_level,
                    started: level_start,
                    decided: Some(dec_time),
                    outcome: Some(dec_out),
                    silence: silence_tag,
                    judgment: j_failed,
                    appealed: Some(*at_a),
                });
                current_level += 1;
                level_start = *at_a;
                continue;
            }

            if t < appeal_by {
                history.push(LevelHistoryItem {
                    level: current_level,
                    started: level_start,
                    decided: Some(dec_time),
                    outcome: Some(dec_out),
                    silence: silence_tag,
                    judgment: j_failed,
                    appealed: None,
                });
                let fault_proofs = collect_faults(&judgments);
                return Ok(CaseStatus {
                    case_id: case_id.to_string(),
                    charter_id: charter.charter_id.clone(),
                    party: stored.rec.party.clone(),
                    at: t,
                    as_of,
                    settled,
                    stage: "awaiting_appeal".to_string(),
                    finality_mode: None,
                    level: current_level,
                    final_reached: false,
                    dispute_by: None,
                    decide_by: None,
                    appeal_by: Some(appeal_by),
                    outcome: latest_outcome,
                    history,
                    judgments,
                    deviations,
                    court_orders: emitted_orders,
                    fault_proofs,
                    limitations,
                });
            }

            history.push(LevelHistoryItem {
                level: current_level,
                started: level_start,
                decided: Some(dec_time),
                outcome: Some(dec_out),
                silence: silence_tag,
                judgment: j_failed,
                appealed: None,
            });
            let fault_proofs = collect_faults(&judgments);
            return Ok(CaseStatus {
                case_id: case_id.to_string(),
                charter_id: charter.charter_id.clone(),
                party: stored.rec.party.clone(),
                at: t,
                as_of,
                settled,
                stage: "final".to_string(),
                finality_mode: Some("adjudicated".to_string()),
                level: current_level,
                final_reached: true,
                dispute_by: None,
                decide_by: None,
                appeal_by: Some(appeal_by),
                outcome: latest_outcome,
                history,
                judgments,
                deviations,
                court_orders: emitted_orders,
                fault_proofs,
                limitations,
            });
        }
    }
}

/// Exact integer / fixed-scale decimal parser (e.g. `"75000"` or `"75000.00"` -> cents `7500000`).
pub fn parse_scaled_decimal(s: &str) -> Option<i128> {
    if let Some((whole, frac)) = s.split_once('.') {
        if frac.is_empty() || frac.len() > 2 || !frac.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let w = parse_nonneg_part(whole)?;
        let f: i128 = frac.parse().ok()?;
        let scaled_f = if frac.len() == 1 { f * 10 } else { f };
        w.checked_mul(100)?.checked_add(scaled_f)
    } else {
        parse_nonneg_part(s)?.checked_mul(100)
    }
}

fn parse_nonneg_part(s: &str) -> Option<i128> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if s.len() > 1 && s.starts_with('0') {
        return None;
    }
    s.parse::<i128>().ok()
}

struct FlatRun<'a> {
    operator: &'a str,
    model_id: &'a str,
    model_digest: &'a str,
    outcome: &'a str,
    trust_level: Option<u8>,
    measurements: Vec<String>,
}

fn aggregate_outcomes(aggregation: &str, runs: &[FlatRun<'_>]) -> String {
    match aggregation {
        "majority" => {
            let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
            for r in runs {
                *counts.entry(r.outcome).or_insert(0) += 1;
            }
            counts
                .into_iter()
                .find(|(_, c)| *c * 2 > runs.len())
                .map(|(k, _)| k.to_string())
                .unwrap_or_else(|| "split".to_string())
        }
        "unanimous" => {
            let first = runs[0].outcome;
            if runs.iter().all(|r| r.outcome == first) {
                first.to_string()
            } else {
                "split".to_string()
            }
        }
        "median" => {
            let mut vals: Vec<(i128, &str)> = runs
                .iter()
                .filter_map(|r| Some((parse_scaled_decimal(r.outcome)?, r.outcome)))
                .collect();
            vals.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(b.1)));
            if vals.is_empty() {
                "split".to_string()
            } else {
                // Lower median for even counts per recourse spec.
                vals[(vals.len() - 1) / 2].1.to_string()
            }
        }
        _ => "split".to_string(),
    }
}

pub fn format_beacon_hex(bytes: &[u8; 32]) -> String {
    hex_encode(bytes)
}

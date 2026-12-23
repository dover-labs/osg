// SPDX-License-Identifier: Apache-2.0
//! AI model weight manifests (`osg.model-manifest/1`) and hardware/CEM-bound inference
//! proofs (`osg.inference-proof/1`) composing `envelope::merkle`, `envelope::attestation`,
//! `envelope_jev::asic`, and `cem-core`.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::{
    cem_evaluate_settlement, domain_digest, env_merkle, parse_utc_timestamp, valid_sha256_id,
    verify_notarization, AssurancePolicy, CemEvalStatus, CemSettlementAction, CemSettlementTrigger,
    CemSourceClass, CemUnitQuantities, CemUnitRecord, ChainAnchorReceipt, Domain, Id, KeyResolver,
    Notarization, PropertyState, SignatureObj, CEM_MANDATORY_LIMITATIONS, DOMAIN_SIG,
    MANDATORY_LIMITATIONS,
};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StorageLocator {
    pub scheme: String,
    pub locator: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelManifest {
    pub schema: String,
    pub manifest_id: String,
    pub model_id: String,
    pub model_family: String,
    pub architecture_id: String,
    pub quantization: String,
    pub deterministic_seed: u64,
    pub chunk_size_bytes: u64,
    pub total_bytes: u64,
    pub shard_digests: Vec<String>,
    pub weights_merkle_root: String,
    pub storage_locators: Vec<StorageLocator>,
    pub anchor_receipts: Vec<ChainAnchorReceipt>,
    pub allowed_measurements: Vec<String>,
    pub sig_set: Vec<SignatureObj>,
}

impl ModelManifest {
    pub fn compute_weights_root(shard_digests: &[String]) -> Result<String, String> {
        if shard_digests.is_empty() {
            return Err("shard_digests cannot be empty".into());
        }
        let mut ids = Vec::with_capacity(shard_digests.len());
        for s in shard_digests {
            ids.push(Id::parse(s).ok_or_else(|| format!("invalid shard digest: {s}"))?);
        }
        let root = env_merkle::counted_root(&Domain::new("osg", 1).unwrap(), &ids)
            .ok_or("empty shard list")?;
        Ok(root.as_str().to_string())
    }

    pub fn compute_manifest_id(&self) -> Result<String, String> {
        let body = json!({
            "schema": self.schema,
            "model_id": self.model_id,
            "model_family": self.model_family,
            "architecture_id": self.architecture_id,
            "quantization": self.quantization,
            "deterministic_seed": self.deterministic_seed,
            "chunk_size_bytes": self.chunk_size_bytes,
            "total_bytes": self.total_bytes,
            "shard_digests": self.shard_digests,
            "weights_merkle_root": self.weights_merkle_root,
            "storage_locators": self.storage_locators,
            "allowed_measurements": self.allowed_measurements,
        });
        domain_digest("osg", "model-manifest", &body).map_err(|e| e.0)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelManifestReport {
    pub manifest_id: String,
    pub model_id: String,
    pub model_family: String,
    pub weights_merkle_root: String,
    pub valid: bool,
    pub confirmed_chains: Vec<String>,
    pub verified_signers: Vec<String>,
    pub errors: Vec<String>,
}

/// Verify an `osg.model-manifest/1`: recompute counted Merkle root over weight shards,
/// recompute `manifest_id`, verify Ed25519 signers, validate storage locators, and confirm
/// at least one chain-agnostic anchor receipt.
pub fn verify_model_manifest(
    manifest: &ModelManifest,
    keys: &KeyResolver,
    accepted_chains: &[String],
) -> ModelManifestReport {
    let mut errors = Vec::new();
    let mut confirmed_chains = Vec::new();
    let mut verified_signers = Vec::new();

    if manifest.schema != "osg.model-manifest/1" {
        errors.push("schema must be osg.model-manifest/1".into());
    }
    if !matches!(
        manifest.quantization.as_str(),
        "jev-q4" | "int4-det" | "int8-det" | "fp8-det" | "bf16-det"
    ) {
        errors.push(format!("unsupported quantization: {}", manifest.quantization));
    }
    if manifest.chunk_size_bytes == 0 || manifest.total_bytes == 0 {
        errors.push("chunk_size_bytes and total_bytes must be >= 1".into());
    } else {
        let expected_shards = manifest.total_bytes.div_ceil(manifest.chunk_size_bytes);
        if manifest.shard_digests.len() as u64 != expected_shards {
            errors.push(format!(
                "shard count {} does not match ceil(total_bytes / chunk_size_bytes) = {}",
                manifest.shard_digests.len(),
                expected_shards
            ));
        }
    }
    match ModelManifest::compute_weights_root(&manifest.shard_digests) {
        Ok(root) if root == manifest.weights_merkle_root => {}
        Ok(_) => errors.push("weights_merkle_root does not match counted Merkle root of shards".into()),
        Err(e) => errors.push(e),
    }
    match manifest.compute_manifest_id() {
        Ok(mid) if mid == manifest.manifest_id => {}
        Ok(_) => errors.push("manifest_id digest mismatch".into()),
        Err(e) => errors.push(e),
    }
    if manifest.storage_locators.is_empty() {
        errors.push("storage_locators must be non-empty".into());
    } else {
        for loc in &manifest.storage_locators {
            if !matches!(
                loc.scheme.as_str(),
                "ipfs" | "arweave" | "filecoin" | "https-sha256"
            ) || loc.locator.is_empty()
            {
                errors.push(format!("invalid storage locator scheme: {}", loc.scheme));
            }
        }
    }
    if manifest.allowed_measurements.is_empty() {
        errors.push("allowed_measurements must be non-empty".into());
    }
    if manifest.sig_set.is_empty() {
        errors.push("sig_set must be non-empty".into());
    } else {
        let mut seen = BTreeSet::new();
        for s in &manifest.sig_set {
            if !seen.insert(s.key_id.clone()) {
                errors.push("duplicate manifest signer".into());
                continue;
            }
            match keys.resolve(&s.key_id) {
                Some(pk) if s.verify(pk, "osg", DOMAIN_SIG, &manifest.manifest_id) => {
                    verified_signers.push(s.key_id.clone());
                }
                _ => errors.push(format!("manifest signature failed for {}", s.key_id)),
            }
        }
    }
    if manifest.anchor_receipts.is_empty() {
        errors.push("manifest requires at least one on-chain anchor_receipt".into());
    } else {
        for ar in &manifest.anchor_receipts {
            if !accepted_chains.is_empty() && !accepted_chains.contains(&ar.chain_id) {
                continue;
            }
            match ar.verify_inclusion_for(&manifest.manifest_id) {
                Ok(_) => confirmed_chains.push(ar.chain_id.clone()),
                Err(e) => errors.push(format!("chain anchor {} failed: {e}", ar.chain_id)),
            }
        }
        if confirmed_chains.is_empty() {
            errors.push("no accepted chain anchor confirmed manifest_id".into());
        }
    }

    ModelManifestReport {
        manifest_id: manifest.manifest_id.clone(),
        model_id: manifest.model_id.clone(),
        model_family: manifest.model_family.clone(),
        weights_merkle_root: manifest.weights_merkle_root.clone(),
        valid: errors.is_empty(),
        confirmed_chains,
        verified_signers,
        errors,
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CemComputeEvidence {
    pub profile_id: String,
    pub delivery_set: Vec<String>,
    pub gpus_per_node: u64,
    pub nodes: u64,
    pub window_seconds: u64,
    pub matched_gpu_seconds: u64,
    pub status: String,
    pub source_classes: Vec<String>,
    pub finality_epoch: u64,
}

impl CemComputeEvidence {
    pub fn verify_with_cem_core(
        &self,
        now_epoch: u64,
        require_hardware_attested: bool,
    ) -> Result<u64, String> {
        let status = match self.status.as_str() {
            "matched" => CemEvalStatus::Matched,
            "potential_discrepancy" => CemEvalStatus::PotentialDiscrepancy,
            "unobserved" => CemEvalStatus::Unobserved,
            "indeterminate" => CemEvalStatus::Indeterminate,
            other => return Err(format!("unknown cem status: {other}")),
        };
        let mut classes = Vec::with_capacity(self.source_classes.len());
        for s in &self.source_classes {
            let sc = match s.as_str() {
                "derived" => CemSourceClass::Derived,
                "guest-observed" => CemSourceClass::GuestObserved,
                "externally-observed" => CemSourceClass::ExternallyObserved,
                "co-signed" => CemSourceClass::CoSigned,
                "hardware-attested" => CemSourceClass::HardwareAttested,
                other => return Err(format!("unknown cem source_class: {other}")),
            };
            classes.push(sc);
        }
        let nominal = self
            .gpus_per_node
            .checked_mul(self.nodes)
            .and_then(|v| v.checked_mul(self.window_seconds))
            .ok_or("cem nominal_gpu_seconds overflow")?;
        if self.matched_gpu_seconds > nominal {
            return Err("matched_gpu_seconds exceeds nominal_gpu_seconds".into());
        }
        let quantities = match status {
            CemEvalStatus::Matched => CemUnitQuantities {
                matched: self.matched_gpu_seconds,
                potential_discrepancy: 0,
                indeterminate: 0,
                unobserved: 0,
            },
            CemEvalStatus::PotentialDiscrepancy => CemUnitQuantities {
                matched: 0,
                potential_discrepancy: nominal,
                indeterminate: 0,
                unobserved: 0,
            },
            CemEvalStatus::Unobserved => CemUnitQuantities {
                matched: 0,
                potential_discrepancy: 0,
                indeterminate: 0,
                unobserved: nominal,
            },
            CemEvalStatus::Indeterminate => CemUnitQuantities {
                matched: 0,
                potential_discrepancy: 0,
                indeterminate: nominal,
                unobserved: 0,
            },
        };
        let unit = CemUnitRecord {
            unit_def: cem_core::UNIT_DEF_ID,
            profile_id: self.profile_id.clone(),
            delivery_set: self.delivery_set.clone(),
            gpus_per_node: self.gpus_per_node,
            nodes: self.nodes,
            window_seconds: self.window_seconds,
            nominal_gpu_seconds: nominal,
            status,
            quantities,
            source_classes: classes,
        };
        let mut accepted = BTreeSet::new();
        accepted.insert(CemSourceClass::HardwareAttested);
        if !require_hardware_attested {
            accepted.insert(CemSourceClass::CoSigned);
            accepted.insert(CemSourceClass::ExternallyObserved);
            accepted.insert(CemSourceClass::Derived);
        }
        let trigger = CemSettlementTrigger {
            accepted_source_classes: accepted,
            challenge_window_secs: 0,
            explicit_discrepancy_remedy: false,
        };
        match cem_evaluate_settlement(&unit, &trigger, self.finality_epoch, now_epoch, false) {
            Ok(CemSettlementAction::ReleaseMatchedPayment { gpu_seconds }) if gpu_seconds > 0 => {
                Ok(gpu_seconds)
            }
            Ok(_) => Err("cem unit did not resolve to positive matched GPU-seconds".into()),
            Err(e) => Err(format!("cem-core rejected compute evidence: {e:?}")),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InferenceProof {
    pub schema: String,
    pub proof_id: String,
    pub model_manifest_id: String,
    pub weights_merkle_root: String,
    pub input_digest: String,
    pub output_digest: String,
    pub execution_class: String,
    pub evaluated_at: String,
    pub notarization: Notarization,
    #[serde(default)]
    pub cem_unit: Option<CemComputeEvidence>,
    pub sig: SignatureObj,
}

impl InferenceProof {
    pub fn compute_proof_id(&self) -> Result<String, String> {
        let body = json!({
            "schema": self.schema,
            "model_manifest_id": self.model_manifest_id,
            "weights_merkle_root": self.weights_merkle_root,
            "input_digest": self.input_digest,
            "output_digest": self.output_digest,
            "execution_class": self.execution_class,
            "evaluated_at": self.evaluated_at,
        });
        domain_digest("osg", "inference-proof", &body).map_err(|e| e.0)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InferenceProofReport {
    pub proof_id: String,
    pub model_manifest_id: String,
    pub weights_merkle_root: String,
    pub valid: bool,
    pub trust_level: Option<u8>,
    pub matched_gpu_seconds: Option<u64>,
    pub accepted_measurements: Vec<String>,
    pub errors: Vec<String>,
    pub limitations: Vec<String>,
}

/// Verify an `osg.inference-proof/1` end-to-end against its pinned `osg.model-manifest/1`,
/// `osg.assurance-policy/1`, hardware TEE/ASIC attestation, chain/log anchor, and `cem-core`
/// Matched GPU-Seconds compute evidence.
pub fn verify_inference_proof(
    proof: &InferenceProof,
    manifest: &ModelManifest,
    policy: &AssurancePolicy,
    keys: &KeyResolver,
) -> InferenceProofReport {
    let mut errors = Vec::new();
    let mut limitations: Vec<String> = MANDATORY_LIMITATIONS.iter().map(|s| (*s).into()).collect();
    if proof.cem_unit.is_some() || policy.require_cem_hardware_attested {
        limitations.extend(CEM_MANDATORY_LIMITATIONS.iter().map(|s| (*s).into()));
    }

    if proof.schema != "osg.inference-proof/1" {
        errors.push("schema must be osg.inference-proof/1".into());
    }
    if !matches!(proof.execution_class.as_str(), "E1" | "E2" | "E3" | "E4") {
        errors.push("invalid execution_class".into());
    }
    if !valid_sha256_id(&proof.input_digest) || !valid_sha256_id(&proof.output_digest) {
        errors.push("invalid input_digest or output_digest".into());
    }
    let eval_ts = match parse_utc_timestamp(&proof.evaluated_at) {
        Ok(ts) if ts >= 0 => ts as u64,
        _ => {
            errors.push("invalid evaluated_at UTC timestamp".into());
            0
        }
    };
    match proof.compute_proof_id() {
        Ok(pid) if pid == proof.proof_id => {}
        Ok(_) => errors.push("proof_id digest mismatch".into()),
        Err(e) => errors.push(e),
    }

    let mrep = verify_model_manifest(manifest, keys, &policy.accepted_chains);
    if !mrep.valid {
        errors.push(format!("pinned model manifest invalid: {}", mrep.errors.join("; ")));
    }
    if proof.model_manifest_id != manifest.manifest_id {
        errors.push("proof model_manifest_id does not match manifest".into());
    }
    if proof.weights_merkle_root != manifest.weights_merkle_root {
        errors.push("proof weights_merkle_root does not match manifest".into());
    }
    match keys.resolve(&proof.sig.key_id) {
        Some(pk) if proof.sig.verify(pk, "osg", DOMAIN_SIG, &proof.proof_id) => {}
        _ => errors.push("inference proof signature verification failed".into()),
    }
    if proof.notarization.subject_id != proof.proof_id
        || proof.notarization.subject_kind != "inference_proof"
    {
        errors.push("notarization subject must bind proof_id as inference_proof".into());
    }

    let nrep = verify_notarization(&proof.notarization, policy, keys, None);
    if !nrep.valid || !nrep.policy_passed {
        errors.push("inference proof notarization failed assurance policy".into());
    }
    if nrep.properties.anchored != PropertyState::True {
        errors.push("inference proof must be anchored to a log or chain".into());
    }
    if nrep.properties.attested != PropertyState::True {
        errors.push("inference proof must carry a verified TEE or ASIC attestation".into());
    }
    let meas_matches_manifest = nrep
        .accepted_measurements
        .iter()
        .any(|m| manifest.allowed_measurements.contains(m));
    if !meas_matches_manifest {
        errors.push("verified hardware measurement is not allowlisted by model manifest".into());
    }

    let mut matched_gpu_seconds = None;
    match &proof.cem_unit {
        Some(cem) => match cem.verify_with_cem_core(eval_ts, policy.require_cem_hardware_attested) {
            Ok(secs) => matched_gpu_seconds = Some(secs),
            Err(e) => errors.push(e),
        },
        None if policy.require_cem_hardware_attested => {
            errors.push("policy requires CEM hardware-attested compute evidence".into());
        }
        None => {}
    }

    InferenceProofReport {
        proof_id: proof.proof_id.clone(),
        model_manifest_id: proof.model_manifest_id.clone(),
        weights_merkle_root: proof.weights_merkle_root.clone(),
        valid: errors.is_empty(),
        trust_level: nrep.trust_level,
        matched_gpu_seconds,
        accepted_measurements: nrep.accepted_measurements,
        errors,
        limitations,
    }
}

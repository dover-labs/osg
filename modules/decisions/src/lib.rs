// SPDX-License-Identifier: Apache-2.0
//! OSG Module 02: Decisions, Automatic Judgment, Anti-Corruption Panels, and Courts
//! composing `osg-engine`, `osg-assurance`, `osg-portals`, `osg-governance`, `rito`, and `rp`.

#![deny(
    unsafe_op_in_unsafe_fn,
    clippy::float_arithmetic,
    clippy::float_cmp,
    clippy::float_cmp_const
)]

pub mod auto_judge;
pub mod integrity;
pub mod ledger;
pub mod model;

pub use auto_judge::{
    evaluate_auto_judgment, AutoJudgmentOutput, AutoJudgmentRequest, BundleDocument, BundleFiles,
    BundleVersionEntry,
};
pub use integrity::{
    build_fault_proof, compute_panel_commit_digest, draw_diverse_panel, enforce_genesis_separation,
    validate_model_family_diversity, FaultProof, PanelCommitRecord, RewardClaim,
};
pub use ledger::{CaseStatus, DecisionLedger, EntryOutcome};
pub use model::*;

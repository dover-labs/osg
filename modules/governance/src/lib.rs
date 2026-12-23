// SPDX-License-Identifier: Apache-2.0
//! OSG Governance Fabric: anti-drift (`rp::interp`), anti-rift schism monitoring,
//! anonymized post-normative law performance vectors, and counterfactual `rp.act/1`
//! amendment simulation.

#![deny(
    unsafe_op_in_unsafe_fn,
    clippy::float_arithmetic,
    clippy::float_cmp,
    clippy::float_cmp_const
)]

pub mod drift;
pub mod postnorm;

pub use drift::{
    evaluate_antidrift_and_rift, evaluate_golden_suite, verify_interp_floor, GoldenCase,
    GoldenEvalResult, InterpFloorReport, RiftAlert, RiftEvalRequest, RiftIndicators,
    RiftTelemetrySample, RiftThresholds,
};
pub use postnorm::{
    aggregate_law_vectors, evaluate_postnorm_policy, simulate_amendment_counterfactual,
    CaseOutcomeSnapshot, CounterfactualDelta, CounterfactualRequest, HistoricalCaseInput,
    LawVector, LawVectorMetrics, PostNormEvalReport, PostNormPolicy, ReviewTrigger,
    RuleBundleFiles, RuleBundleVersion,
};

export type PropertyState = "true" | "false" | "not_applicable";

export interface DecisionsErrorValue {
  kind: string;
  message: string;
}

export type DecisionsOutcome<T> =
  | { ok: true; result: T }
  | { ok: false; error: DecisionsErrorValue };

export type DecisionsRawOutcome =
  | { ok: true; json: string }
  | { ok: false; error: DecisionsErrorValue };

export interface TrustProperties {
  signed: PropertyState;
  anchored: PropertyState;
  attested: PropertyState;
  inputs_attested: PropertyState;
  cosigned: PropertyState;
}

export interface AssuranceReport {
  subject_id: string;
  subject_kind: string;
  valid: boolean;
  trust_level: number | null;
  properties: TrustProperties;
  policy_digest: string;
  policy_passed: boolean;
  failures: string[];
  verified_signers: string[];
  confirmed_logs: string[];
  accepted_measurements: string[];
  verified_cosigners: string[];
  checks: Array<{ name: string; status: string; detail: string }>;
  limitations: string[];
}

export interface InferenceProofReport {
  proof_id: string;
  model_manifest_id: string;
  weights_merkle_root: string;
  valid: boolean;
  trust_level: number | null;
  matched_gpu_seconds: number | null;
  accepted_measurements: string[];
  errors: string[];
  limitations: string[];
}

export interface RewardClaim {
  beneficiary: string;
  share_bp: number;
  bond_sink_ref: string;
}

export interface FaultProof {
  schema: "osg.fault-proof/1";
  proof_id: string;
  fault_kind:
    | "equivocation"
    | "non_reveal"
    | "liveness_omission"
    | "weight_mismatch"
    | "portal_contradiction"
    | "frivolous_challenge";
  actor_id: string;
  case_id: string | null;
  level: number | null;
  evidence_digests: string[];
  slash_eligible: boolean;
  honest_minority_shielded: boolean;
  reward_claim: RewardClaim | null;
  detected_at: string;
}

export interface RiftIndicators {
  open_fork_persistence_bp: number;
  max_open_fork_age_seconds: number;
  panel_dispersion_bp: number;
  authority_deviation_bp: number;
  portal_schism_bp: number;
  ghost_rate_bp: number;
  golden_flip_rate_bp: number;
}

export interface RiftAlert {
  schema: "osg.rift-alert/1";
  alert_id: string;
  jurisdiction_id: string;
  rule_id: string;
  epoch_start: string;
  epoch_end: string;
  indicators: RiftIndicators;
  breached_thresholds: string[];
  floor_preserved: boolean;
  drift_blocked: boolean;
  recommended_action: "none" | "reconcile_via_rito" | "rulediff_amendment" | "block_promotion";
  emitted_at: string;
}

export interface AntiDriftRiftReport {
  alert: RiftAlert;
  golden: {
    total_cases: number;
    flipped_cases: number;
    floor_protected_flips: number;
    golden_flip_rate_bp: number;
    passed: boolean;
    flipped_case_ids: string[];
  };
  interp_floor: {
    layer_id: string;
    seq: number;
    base_floor: [number, number, number];
    effective: [number, number, number];
    floor_preserved: boolean;
    expired_to_floor: boolean;
    rejected_diffs: string[];
  } | null;
}

export interface LawVector {
  schema: "osg.law-vector/1";
  vector_id: string;
  jurisdiction_id: string;
  rule_id: string;
  provision_address: string;
  fork_id: string | null;
  epoch_id: string;
  epoch_start: string;
  epoch_end: string;
  sample_size: number;
  metrics: Record<string, number>;
  friction_bp: number;
  drift_l1_bp: number | null;
}

export interface PostNormEvalReport {
  policy_id: string;
  vectors: LawVector[];
  triggers: Array<{
    provision_address: string;
    fork_id: string | null;
    trigger_kind: "clarify_fork" | "mandatory_review" | "sunset_draft";
    consecutive_breach_epochs: number;
    latest_friction_bp: number;
    breached_metrics: string[];
    sunset_grace_seconds: number;
  }>;
}

export interface CounterfactualDelta {
  cases_replayed: number;
  baseline_ghost_bp: number;
  proposed_ghost_bp: number;
  ghost_delta_bp: number;
  baseline_open_fork_bp: number;
  proposed_open_fork_bp: number;
  open_fork_delta_bp: number;
  flipped_cases: number;
  flipped_case_ids: string[];
  rp_checked: boolean;
  rp_all_accepted: boolean;
  rp_findings: string[];
}

export interface VerifiedFieldProvenance {
  field: string;
  fact_id: string;
  portal_id: string;
  publisher_id: string;
  observed_at: string;
  trust_level: number | null;
  policy_digest: string;
  accepted_measurements: string[];
}

export interface VerifiedFactsSnapshot {
  subject_id: string;
  as_of_date: string;
  at_ts: number;
  facts: Record<string, unknown>;
  facts_digest: string;
  provenance: VerifiedFieldProvenance[];
}

export interface AutoJudgmentOutput {
  mode: "automatic" | "escalated";
  charter_id: string;
  rule_id: string;
  subject_id: string;
  as_of_date: string;
  evaluated_at: string;
  execution_class: "E0" | "E1" | "E2" | "E3" | "E4";
  bundle_sha256: string;
  engine_wasm_sha256: string;
  facts_digest: string;
  fact_ids: string[];
  provenance: VerifiedFieldProvenance[];
  working_answer: Record<string, unknown> | null;
  outcome: string | null;
  trace_digest: string;
  escalation_reasons: string[];
  escalation_level: number | null;
  dispute_window_ends_at: number | null;
  limitations: string[];
}

export interface EntryOutcome {
  index: number;
  time: string;
  schema: string;
  accepted: boolean;
  reason: string | null;
}

export interface PanelRunView {
  operator_id: string;
  model_id: string;
  model_digest: string;
  outcome: string;
  differs: boolean | null;
  outside_tolerance: boolean | null;
  trust_level: number | null;
  accepted_measurements: string[];
}

export interface JudgmentView {
  level: number;
  aggregation: string;
  panel: string[];
  commit_by: number | null;
  commits: string[];
  run_by: number;
  state: string;
  runs: PanelRunView[];
  absent: string[];
  aggregate: string | null;
}

export interface DeviationView {
  level: number;
  by: string;
  aggregate: string;
  outcome: string;
  reasons: string | null;
}

export interface LevelHistoryItem {
  level: number;
  started: number;
  decided: number | null;
  outcome: string | null;
  silence: string | null;
  judgment: string | null;
  appealed: number | null;
}

export interface EmittedCourtOrder {
  order_id: string;
  level: number;
  authority_id: string;
  order_kind: "court_flag" | "closure";
  fork_id: string | null;
  closes_globally: boolean;
  court_flag: Record<string, unknown> | null;
  closure: Record<string, unknown> | null;
  trust_level: number | null;
}

export interface CaseStatus {
  case_id: string;
  charter_id: string;
  party: string;
  at: number;
  as_of: number;
  settled: boolean;
  stage: string;
  finality_mode: string | null;
  level: number;
  final_reached: boolean;
  dispute_by: number | null;
  decide_by: number | null;
  appeal_by: number | null;
  outcome: string | null;
  history: LevelHistoryItem[];
  judgments: JudgmentView[];
  deviations: DeviationView[];
  court_orders: EmittedCourtOrder[];
  fault_proofs: FaultProof[];
  limitations: string[];
}

export interface LedgerReplayOutput {
  entries: EntryOutcome[];
  statuses: CaseStatus[];
  global_fault_proofs: FaultProof[];
}

export interface DecisionsRuntime {
  readonly wasmMemoryByteLength: number;
  verifyNotarization(request: Record<string, unknown>): DecisionsOutcome<AssuranceReport>;
  verifyNotarizationRaw(jsonText: string): DecisionsRawOutcome;
  verifyModelProof(request: Record<string, unknown>): DecisionsOutcome<InferenceProofReport>;
  verifyModelProofRaw(jsonText: string): DecisionsRawOutcome;
  verifyPortalFacts(request: Record<string, unknown>): DecisionsOutcome<VerifiedFactsSnapshot>;
  verifyPortalFactsRaw(jsonText: string): DecisionsRawOutcome;
  evaluateAutoJudgment(request: Record<string, unknown>): DecisionsOutcome<AutoJudgmentOutput>;
  evaluateAutoJudgmentRaw(jsonText: string): DecisionsRawOutcome;
  replayDecisionLedger(request: Record<string, unknown>): DecisionsOutcome<LedgerReplayOutput>;
  replayDecisionLedgerRaw(jsonText: string): DecisionsRawOutcome;
  evaluateAntiDriftRift(request: Record<string, unknown>): DecisionsOutcome<AntiDriftRiftReport>;
  evaluateAntiDriftRiftRaw(jsonText: string): DecisionsRawOutcome;
  evaluatePostNorm(request: Record<string, unknown>): DecisionsOutcome<PostNormEvalReport>;
  evaluatePostNormRaw(jsonText: string): DecisionsRawOutcome;
  simulateAmendment(request: Record<string, unknown>): DecisionsOutcome<CounterfactualDelta>;
  simulateAmendmentRaw(jsonText: string): DecisionsRawOutcome;
}

export type LoadDecisionsOutcome =
  | { ok: true; decisions: DecisionsRuntime }
  | { ok: false; error: DecisionsErrorValue };

export declare class DecisionsLoadError extends Error {
  readonly kind: string;
  readonly error: DecisionsErrorValue;
  constructor(error: DecisionsErrorValue);
}

export declare function tryLoadDecisions(
  wasmBytes: BufferSource | WebAssembly.Module,
): Promise<LoadDecisionsOutcome>;

export declare function loadDecisions(
  wasmBytes: BufferSource | WebAssembly.Module,
): Promise<DecisionsRuntime>;

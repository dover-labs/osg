export type GhostReason = "unsupported" | "override" | "proposal";

export type ForkState = "open" | "contested" | "closed";

export type SupportLevel = 0 | 1 | 2 | 3 | 4 | 5;

export type ScalarValue = string | number | boolean | null;

/**
 * Map of primary obligation outputs. Monetary and quantity amounts are decimal strings
 * (scale 2, e.g. "75000.00") and are never converted to JavaScript numbers.
 */
export type AnswerMap = Record<string, ScalarValue>;

export interface ClosureRecord {
  act: string;
  author: string;
  operation: "resolve" | "prune";
  scope: "everyone" | "one party" | "one_party";
  source: string;
  valid_from: string;
  target_branch?: string;
}

export interface CourtFlagInterval {
  start: string | null;
  end: string | null;
}

export interface CourtFlagRecord {
  fork_id?: string;
  object: string;
  effect: "pending" | "suspension" | "invalidated" | "other";
  scope: "everyone" | "one party" | "one_party";
  interval?: CourtFlagInterval;
  case: string;
  source: string;
}

export interface ActiveFork {
  id: string;
  support_level: SupportLevel;
  state: ForkState;
  default_branch: string | null;
  chosen_branch: string | null;
  provisions: string[];
  evidence_active?: string[];
  closure?: ClosureRecord | null;
  court?: CourtFlagRecord | null;
  owner_reviewed?: boolean;
  canons?: string[];
  branches: string[];
}

export interface BranchEvaluation {
  fork_choices: Record<string, string>;
  is_default: boolean;
  ghost: boolean;
  ghost_reason: GhostReason | null;
  ghost_reasons: GhostReason[];
  [outputField: string]:
    | Record<string, string>
    | ScalarValue
    | GhostReason[];
}

export interface InputTraceEntry {
  field: string;
  value: ScalarValue | string[];
  addresses: string[];
}

export interface ConstantTraceEntry {
  name: string;
  value: string;
  unit: string;
  address: string;
  overridden: boolean;
}

export interface StepTraceEntry {
  step: string;
  value: string | null;
  addresses: string[];
  fork_id?: string;
  branch_id?: string;
}

export interface EvaluationTrace {
  inputs: InputTraceEntry[];
  constants: ConstantTraceEntry[];
  steps: StepTraceEntry[];
}

/**
 * Evaluation output following spec/schema/result.schema.json.
 * Extra scalar outputs declared by a rule appear as top-level properties.
 */
export interface EvaluationResult {
  subject: string;
  subject_assumed: boolean;
  date: string;
  regime: string;
  working_answer: AnswerMap | null;
  computed: AnswerMap | null;
  ghost: boolean;
  ghost_reason: GhostReason | null;
  ghost_reasons: GhostReason[];
  active_forks: ActiveFork[];
  branch_evaluations: BranchEvaluation[];
  court_flags: CourtFlagRecord[];
  trace: EvaluationTrace;
  [extraOutput: string]: unknown;
}

export interface EvalOverrides {
  forks?: Record<string, string>;
  constants?: Record<string, string | number>;
  proposal?: boolean;
  proposal_acts?: string[];
}

export interface EvaluateRequest {
  facts?: Record<string, unknown> | null;
  date: string;
  overrides?: EvalOverrides | null;
}

export interface EvaluateRawRequest {
  factsJson: string;
  date: string;
  overridesJson?: string | null;
}

export type EngineErrorKind =
  | "non_integer_json_number"
  | "json_parse"
  | "invalid_rule"
  | "invalid_data"
  | "invalid_date"
  | "invalid_number"
  | "invalid_input"
  | "invalid_override"
  | "cyclic_or_forward_binding"
  | "unknown_binding"
  | "unknown_constant"
  | "unknown_fork"
  | "unknown_branch"
  | "unknown_version_target"
  | "unit_mismatch"
  | "type_mismatch"
  | "non_exact_division"
  | "arithmetic_overflow"
  | "lookup_miss"
  | "schedule_miss"
  | "evaluation"
  | "invalid_buffer"
  | "invalid_handle"
  | "invalid_utf8"
  | "invalid_request"
  | "invalid_bundle"
  | "unsupported_bundle_version"
  | "bundle_hash_mismatch"
  | "wasm_trap";

export interface EngineErrorValue {
  kind: EngineErrorKind;
  message: string;
}

export type EvaluateOutcome =
  | { ok: true; result: EvaluationResult }
  | { ok: false; error: EngineErrorValue };

export type EvaluateRawOutcome =
  | { ok: true; json: string }
  | { ok: false; error: EngineErrorValue };

export type LoadEngineOutcome =
  | { ok: true; engine: RuleEngine }
  | { ok: false; error: EngineErrorValue };

export interface RuleEngine {
  readonly bundleSha256: string;
  readonly bundleFormatVersion: string;
  readonly wasmMemoryByteLength: number;
  evaluate(request: EvaluateRequest): EvaluateOutcome;
  evaluateRaw(request: EvaluateRawRequest): EvaluateRawOutcome;
  dispose(): void;
}

export declare class EngineLoadError extends Error {
  readonly kind: EngineErrorKind;
  readonly error: EngineErrorValue;
  constructor(error: EngineErrorValue);
}

export declare function loadEngine(
  wasmBytes: BufferSource | WebAssembly.Module,
  bundleBytes: BufferSource | string,
): Promise<RuleEngine>;

export declare function tryLoadEngine(
  wasmBytes: BufferSource | WebAssembly.Module,
  bundleBytes: BufferSource | string,
): Promise<LoadEngineOutcome>;

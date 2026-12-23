import {
  EngineLoadError,
  loadEngine,
  tryLoadEngine,
  type EvaluateOutcome,
  type EvaluateRawOutcome,
  type EvaluationResult,
  type RuleEngine,
} from "../src/index.js";
import {
  DecisionsLoadError,
  loadDecisions,
  tryLoadDecisions,
  type AntiDriftRiftReport,
  type AssuranceReport,
  type AutoJudgmentOutput,
  type CounterfactualDelta,
  type DecisionsRuntime,
  type InferenceProofReport,
  type LedgerReplayOutput,
  type PostNormEvalReport,
} from "../src/decisions.js";

async function checkTypes(wasmBytes: Uint8Array, bundleText: string): Promise<void> {
  const outcome = await tryLoadEngine(wasmBytes, bundleText);
  if (!outcome.ok) {
    const kind: string = outcome.error.kind;
    const message: string = outcome.error.message;
    void kind;
    void message;
    return;
  }

  const engine: RuleEngine = await loadEngine(wasmBytes, bundleText);
  const sha: string = engine.bundleSha256;
  const ver: string = engine.bundleFormatVersion;
  const mem: number = engine.wasmMemoryByteLength;
  void sha;
  void ver;
  void mem;

  const ev: EvaluateOutcome = engine.evaluate({
    facts: { entity_class: "standard", license_tags: ["custody"], risk_band: "normal" },
    date: "2026-03-15",
    overrides: { proposal_acts: ["act_beta_2026"] },
  });
  if (ev.ok) {
    const res: EvaluationResult = ev.result;
    const subj: string = res.subject;
    const assumed: boolean = res.subject_assumed;
    const ghost: boolean = res.ghost;
    void subj;
    void assumed;
    void ghost;
  }

  const raw: EvaluateRawOutcome = engine.evaluateRaw({
    factsJson: "{}",
    date: "2026-03-15",
    overridesJson: null,
  });
  if (raw.ok) {
    const jsonLine: string = raw.json;
    void jsonLine;
  }

  engine.dispose();

  const errInstance = new EngineLoadError({ kind: "bundle_hash_mismatch", message: "mismatch" });
  void errInstance.kind;

  const decOutcome = await tryLoadDecisions(wasmBytes);
  if (decOutcome.ok) {
    const dec: DecisionsRuntime = await loadDecisions(wasmBytes);
    const nr = dec.verifyNotarization({});
    if (nr.ok) {
      const rep: AssuranceReport = nr.result;
      void rep.trust_level;
    }
    const ar = dec.evaluateAutoJudgment({});
    if (ar.ok) {
      const out: AutoJudgmentOutput = ar.result;
      void out.mode;
    }
    const lr = dec.replayDecisionLedger({});
    if (lr.ok) {
      const replay: LedgerReplayOutput = lr.result;
      void replay.statuses;
    }
    const mr = dec.verifyModelProof({});
    if (mr.ok) {
      const rep: InferenceProofReport = mr.result;
      void rep.matched_gpu_seconds;
    }
    const rr = dec.evaluateAntiDriftRift({});
    if (rr.ok) {
      const rep: AntiDriftRiftReport = rr.result;
      void rep.alert.recommended_action;
    }
    const pr = dec.evaluatePostNorm({});
    if (pr.ok) {
      const rep: PostNormEvalReport = pr.result;
      void rep.triggers;
    }
    const cr = dec.simulateAmendment({});
    if (cr.ok) {
      const rep: CounterfactualDelta = cr.result;
      void rep.ghost_delta_bp;
    }
    const derr = new DecisionsLoadError({ kind: "wasm_trap", message: "trap" });
    void derr.kind;
  }
}

void checkTypes;

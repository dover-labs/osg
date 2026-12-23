// SPDX-License-Identifier: Apache-2.0
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "..", "..");
const distDir = process.env.OSG_DIST_DIR || path.join(repoRoot, "web", "dist");

const { loadDecisions, tryLoadDecisions } = await import(
  pathToFileURL(path.join(distDir, "decisions.js")).href
);

const wasmBytes = fs.readFileSync(path.join(distDir, "osg_decisions.wasm"));
const mod = new WebAssembly.Module(wasmBytes);
assert.equal(WebAssembly.Module.imports(mod).length, 0, "osg_decisions.wasm must have 0 imports");

// Reject invalid wasm bytes gracefully via tryLoadDecisions.
const badLoad = await tryLoadDecisions(new Uint8Array([0, 1, 2, 3]));
assert.equal(badLoad.ok, false);
assert.equal(badLoad.error.kind, "wasm_trap");

const dec = await loadDecisions(mod);
assert.ok(dec.wasmMemoryByteLength > 0);

const pack = JSON.parse(fs.readFileSync(path.join(distDir, "utopia.decisions.json"), "utf-8"));

// 1. L5 Automatic Judgment + Trust Level 4 ASIC notarization + automatic finality.
const autoRes = dec.evaluateAutoJudgment(pack.scenarios.auto_l5.auto_judgment);
assert.equal(autoRes.ok, true, JSON.stringify(autoRes));
assert.equal(autoRes.result.mode, "automatic");
assert.equal(autoRes.result.outcome, "135000.00");
assert.equal(autoRes.result.limitations.length, 7);

const asicRes = dec.verifyNotarization(pack.scenarios.auto_l5.notarization);
assert.equal(asicRes.ok, true);
assert.equal(asicRes.result.policy_passed, true);
assert.equal(asicRes.result.trust_level, 4);
assert.equal(asicRes.result.limitations.length, 4);

const l5Ledger = dec.replayDecisionLedger(pack.scenarios.auto_l5.ledger);
assert.equal(l5Ledger.ok, true);
assert.equal(l5Ledger.result.statuses[0].stage, "final");
assert.equal(l5Ledger.result.statuses[0].finality_mode, "automatic");

// 2. Contested L2 fork escalation -> beacon panel -> argued deviation -> Supreme Court closure order.
const escAj = dec.evaluateAutoJudgment(pack.scenarios.court_escalation.auto_judgment);
assert.equal(escAj.ok, true);
assert.equal(escAj.result.mode, "escalated");
assert.ok(escAj.result.escalation_reasons.includes("insufficient_support_level"));

const escLed = dec.replayDecisionLedger(pack.scenarios.court_escalation.ledger);
assert.equal(escLed.ok, true);
assert.ok(escLed.result.entries.every((e) => e.accepted), JSON.stringify(escLed.result.entries));
const escStatus = escLed.result.statuses[0];
assert.equal(escStatus.stage, "final");
assert.equal(escStatus.outcome, "75000.00");
assert.equal(escStatus.deviations.length, 1);
assert.equal(escStatus.court_orders.length, 1);
assert.equal(escStatus.court_orders[0].closes_globally, true);

// 3. Rito E3 challenge + agency silence escalate + court silence upheld.
const ritoLed = dec.replayDecisionLedger(pack.scenarios.rito_challenge.ledger);
assert.equal(ritoLed.ok, true);
assert.equal(ritoLed.result.statuses[0].stage, "awaiting_decision");
assert.equal(ritoLed.result.statuses[0].level, 1);
assert.equal(ritoLed.result.statuses[1].level, 2);
assert.equal(ritoLed.result.statuses[1].history[0].silence, "escalate");
assert.equal(ritoLed.result.statuses[2].stage, "final");
assert.equal(ritoLed.result.statuses[2].outcome, "135000.00");

// 4. AWS Nitro P-384 COSE_Sign1 Trust Level 4 notarization.
const nitroRes = dec.verifyNotarization(pack.scenarios.notarization_nitro.notarization);
assert.equal(nitroRes.ok, true);
assert.equal(nitroRes.result.policy_passed, true);
assert.equal(nitroRes.result.trust_level, 4);

// 5. All 6 live fault injections fail closed with explicit reasons.
const fStale = dec.evaluateAutoJudgment(pack.faults.stale_fact);
assert.equal(fStale.ok, false);
assert.match(fStale.error.message, /stale fact/i);

const fRevoked = dec.evaluateAutoJudgment(pack.faults.revoked_fact);
assert.equal(fRevoked.ok, false);
assert.match(fRevoked.error.message, /revoked/i);

const fConflict = dec.evaluateAutoJudgment(pack.faults.conflicting_fact);
assert.equal(fConflict.ok, false);
assert.match(fConflict.error.message, /conflicting/i);

const fZeroPcr = dec.verifyNotarization(pack.faults.nitro_zero_pcr0);
assert.equal(fZeroPcr.ok, true);
assert.equal(fZeroPcr.result.policy_passed, false);
assert.equal(fZeroPcr.result.properties.attested, "false");

const fMerkle = dec.verifyNotarization(pack.faults.merkle_tamper);
assert.equal(fMerkle.ok, true);
assert.equal(fMerkle.result.policy_passed, false);
assert.equal(fMerkle.result.properties.anchored, "false");

const fUnargued = dec.replayDecisionLedger(pack.faults.unargued_deviation);
assert.equal(fUnargued.ok, true);
assert.equal(fUnargued.result.entries.at(-1).accepted, false);
assert.match(fUnargued.result.entries.at(-1).reason, /deviation\.reasons/i);

// 6. Unison Governance Fabric Wasm endpoints (AI weights + TEE/CEM + anti-drift/rift + post-normative + counterfactual RuleDiff).
const modelRes = dec.verifyModelProof(pack.model_proof_request);
assert.equal(modelRes.ok, true, JSON.stringify(modelRes));
assert.equal(modelRes.result.valid, true);
assert.equal(modelRes.result.matched_gpu_seconds, 480);

const riftRes = dec.evaluateAntiDriftRift(pack.rift_request);
assert.equal(riftRes.ok, true, JSON.stringify(riftRes));
assert.equal(riftRes.result.alert.floor_preserved, true);
assert.equal(riftRes.result.alert.drift_blocked, false);
assert.equal(riftRes.result.alert.recommended_action, "rulediff_amendment");
assert.deepEqual(riftRes.result.interp_floor.effective, [192, 120, 200]);

const pnRes = dec.evaluatePostNorm(pack.postnorm_request);
assert.equal(pnRes.ok, true, JSON.stringify(pnRes));
assert.equal(pnRes.result.vectors.length, 3);
assert.equal(pnRes.result.triggers.length, 1);
assert.equal(pnRes.result.triggers[0].trigger_kind, "sunset_draft");

const cfRes = dec.simulateAmendment(pack.counterfactual_request);
assert.equal(cfRes.ok, true, JSON.stringify(cfRes));
assert.equal(cfRes.result.cases_replayed, 2);
assert.equal(cfRes.result.ghost_delta_bp, -5000);
assert.equal(cfRes.result.open_fork_delta_bp, -10000);
assert.equal(cfRes.result.rp_all_accepted, true);

// 7. Strict raw JSON float & non-plain-object rejections.
const floatErr = dec.verifyNotarizationRaw('{"x": 1.5}');
assert.equal(floatErr.ok, false);
const nonObjErr = dec.verifyNotarization(null);
assert.equal(nonObjErr.ok, false);
assert.equal(nonObjErr.error.kind, "invalid_input");

// 8. Garbled/hostile request fuzz (800 calls across all 8 Wasm ABI endpoints) + flat-memory soak.
const hostileSamples = [
  "",
  "{",
  "null",
  "[]",
  '{"a":1,"a":2}',
  '{"x":-0}',
  '{"x":1e5}',
  '{"x":9007199254740992}',
  "[".repeat(70) + "1" + "]".repeat(70),
  '{"unknown":true}',
];
for (let i = 0; i < 100; i++) {
  const sample = hostileSamples[i % hostileSamples.length];
  assert.equal(dec.verifyNotarizationRaw(sample).ok, false);
  assert.equal(dec.verifyModelProofRaw(sample).ok, false);
  assert.equal(dec.verifyPortalFactsRaw(sample).ok, false);
  assert.equal(dec.evaluateAutoJudgmentRaw(sample).ok, false);
  assert.equal(dec.replayDecisionLedgerRaw(sample).ok, false);
  assert.equal(dec.evaluateAntiDriftRiftRaw(sample).ok, false);
  assert.equal(dec.evaluatePostNormRaw(sample).ok, false);
  assert.equal(dec.simulateAmendmentRaw(sample).ok, false);
}

// Warm up allocator once, then verify linear memory stays flat across 600 invocations.
for (let i = 0; i < 5; i++) {
  assert.equal(dec.verifyNotarization(pack.scenarios.auto_l5.notarization).ok, true);
  assert.equal(dec.verifyModelProof(pack.model_proof_request).ok, true);
  assert.equal(dec.evaluateAutoJudgment(pack.scenarios.auto_l5.auto_judgment).ok, true);
  assert.equal(dec.replayDecisionLedger(pack.scenarios.court_escalation.ledger).ok, true);
  assert.equal(dec.evaluateAntiDriftRift(pack.rift_request).ok, true);
  assert.equal(dec.evaluatePostNorm(pack.postnorm_request).ok, true);
  assert.equal(dec.simulateAmendment(pack.counterfactual_request).ok, true);
}
const memBefore = dec.wasmMemoryByteLength;
for (let i = 0; i < 100; i++) {
  assert.equal(dec.verifyNotarization(pack.scenarios.auto_l5.notarization).ok, true);
  assert.equal(dec.verifyModelProof(pack.model_proof_request).ok, true);
  assert.equal(dec.evaluateAutoJudgment(pack.scenarios.auto_l5.auto_judgment).ok, true);
  assert.equal(dec.replayDecisionLedger(pack.scenarios.court_escalation.ledger).ok, true);
  assert.equal(dec.evaluateAntiDriftRift(pack.rift_request).ok, true);
  assert.equal(dec.evaluatePostNorm(pack.postnorm_request).ok, true);
}
const memAfter = dec.wasmMemoryByteLength;
assert.equal(
  memAfter,
  memBefore,
  `Wasm linear memory grew during soak test: ${memBefore} -> ${memAfter}`,
);

console.log(
  `DECISIONS_PARITY_PASS scenarios=4 unison=4 faults=6 hostile_calls=800 soak_calls=600 mem_bytes=${memAfter} wasm_bytes=${wasmBytes.length} imports=0`,
);

// SPDX-License-Identifier: Apache-2.0
// Zero-import WebAssembly runtime verification for osg_decisions_wasm.wasm.

import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "..", "..", "..");
const fixturesDir = path.join(repoRoot, "modules", "decisions", "tests", "fixtures", "utopia_decisions");
const targetDir = process.env.CARGO_TARGET_DIR || path.join(repoRoot, "modules", "target");
const wasmPath = path.join(targetDir, "wasm32-unknown-unknown", "release", "osg_decisions_wasm.wasm");

const wasmBytes = fs.readFileSync(wasmPath);
const mod = new WebAssembly.Module(wasmBytes);
const imports = WebAssembly.Module.imports(mod);
assert.equal(imports.length, 0, `expected 0 Wasm imports, got ${JSON.stringify(imports)}`);

const instance = new WebAssembly.Instance(mod, {});
const {
  memory,
  alloc,
  dealloc,
  verify_notarization_abi,
  verify_model_proof_abi,
  verify_portal_facts_abi,
  evaluate_auto_judgment_abi,
  replay_decision_ledger_abi,
  evaluate_antidrift_rift_abi,
  evaluate_postnorm_abi,
  simulate_amendment_abi,
} = instance.exports;

const encoder = new TextEncoder();
const decoder = new TextDecoder();

function callAbi(fn, payloadStr) {
  const bytes = encoder.encode(payloadStr);
  const ptr = alloc(bytes.length);
  new Uint8Array(memory.buffer, ptr, bytes.length).set(bytes);
  const packed = fn(ptr, bytes.length);
  dealloc(ptr, bytes.length);
  const outPtr = Number((packed >> 32n) & 0xffffffffn);
  const outLen = Number(packed & 0xffffffffn);
  const view = new Uint8Array(memory.buffer, outPtr, outLen);
  const status = view[0];
  const body = JSON.parse(decoder.decode(view.subarray(1)));
  return { status, body };
}

// 1. verify_notarization_abi (Level 4 ASIC + C2SP + cosigned)
const notReq = fs.readFileSync(path.join(fixturesDir, "notarization_request.json"), "utf8");
const notRes = callAbi(verify_notarization_abi, notReq);
assert.equal(notRes.status, 0, JSON.stringify(notRes.body));
assert.equal(notRes.body.policy_passed, true);
assert.equal(notRes.body.trust_level, 4);

// 2. verify_portal_facts_abi
const factsReq = fs.readFileSync(path.join(fixturesDir, "portal_facts_request.json"), "utf8");
const factsRes = callAbi(verify_portal_facts_abi, factsReq);
assert.equal(factsRes.status, 0, JSON.stringify(factsRes.body));
assert.equal(factsRes.body.facts.entity_class, "standard");
assert.equal(factsRes.body.provenance.length, 3);

// 3. evaluate_auto_judgment_abi (L5 clean -> 135000.00 CRD)
const ajReq = fs.readFileSync(path.join(fixturesDir, "auto_judgment_request.json"), "utf8");
const ajRes = callAbi(evaluate_auto_judgment_abi, ajReq);
assert.equal(ajRes.status, 0, JSON.stringify(ajRes.body));
assert.equal(ajRes.body.mode, "automatic");
assert.equal(ajRes.body.outcome, "135000.00");

// 4. replay_decision_ledger_abi (automatic finality)
const ledReq = fs.readFileSync(path.join(fixturesDir, "ledger_replay_request.json"), "utf8");
const ledRes = callAbi(replay_decision_ledger_abi, ledReq);
assert.equal(ledRes.status, 0, JSON.stringify(ledRes.body));
assert.equal(ledRes.body.statuses[0].stage, "final");
assert.equal(ledRes.body.statuses[0].finality_mode, "automatic");
assert.equal(ledRes.body.statuses[0].outcome, "135000.00");

// 5. Fail-closed float rejection in Wasm ABI
const floatRes = callAbi(verify_notarization_abi, '{"notarization": 1.5}');
assert.equal(floatRes.status, 1);
assert.match(floatRes.body.message, /fraction or exponent|non-integer/);

// 6-9. Unison governance ABI endpoints (AI weights/CEM, anti-drift/rift, post-normative, counterfactual RuleDiff)
const unisonPack = JSON.parse(
  fs.readFileSync(path.join(fixturesDir, "unison_workbench_pack.json"), "utf8"),
);
const modelRes = callAbi(verify_model_proof_abi, JSON.stringify(unisonPack.model_proof_request));
assert.equal(modelRes.status, 0, JSON.stringify(modelRes.body));
assert.equal(modelRes.body.valid, true);
assert.equal(modelRes.body.matched_gpu_seconds, 480);

const riftRes = callAbi(evaluate_antidrift_rift_abi, JSON.stringify(unisonPack.rift_request));
assert.equal(riftRes.status, 0, JSON.stringify(riftRes.body));
assert.equal(riftRes.body.alert.floor_preserved, true);
assert.equal(riftRes.body.alert.recommended_action, "rulediff_amendment");

const pnRes = callAbi(evaluate_postnorm_abi, JSON.stringify(unisonPack.postnorm_request));
assert.equal(pnRes.status, 0, JSON.stringify(pnRes.body));
assert.equal(pnRes.body.vectors.length, 3);
assert.equal(pnRes.body.triggers[0].trigger_kind, "sunset_draft");

const cfRes = callAbi(simulate_amendment_abi, JSON.stringify(unisonPack.counterfactual_request));
assert.equal(cfRes.status, 0, JSON.stringify(cfRes.body));
assert.equal(cfRes.body.ghost_delta_bp, -5000);
assert.equal(cfRes.body.open_fork_delta_bp, -10000);
assert.equal(cfRes.body.rp_all_accepted, true);

console.log(
  `DECISIONS_WASM_RUNTIME_PASS bytes=${wasmBytes.length} imports=0 checks=9`
);

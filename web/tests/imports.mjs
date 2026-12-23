import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "..", "..");
const distDir = process.env.OSG_DIST_DIR || path.join(repoRoot, "web", "dist");
const wasmPath = path.join(distDir, "osg_engine.wasm");
const decWasmPath = path.join(distDir, "osg_decisions.wasm");
const bundlePath = path.join(distDir, "utopia.bundle.json");
const decPackPath = path.join(distDir, "utopia.decisions.json");

const ALLOWED_IMPORTS = [];

const wasmBytes = fs.readFileSync(wasmPath);
const wasmModule = new WebAssembly.Module(wasmBytes);
const imports = WebAssembly.Module.imports(wasmModule);

const unexpected = imports.filter(
  (imp) => !ALLOWED_IMPORTS.some((a) => a.module === imp.module && a.name === imp.name),
);
assert.equal(
  unexpected.length,
  0,
  `Unexpected Wasm imports found in osg_engine.wasm: ${JSON.stringify(unexpected)}`,
);

const exportsList = WebAssembly.Module.exports(wasmModule);
const exportNames = new Set(exportsList.map((e) => e.name));
for (const req of [
  "memory",
  "alloc_input",
  "last_output_len",
  "load_engine",
  "evaluate",
  "free_engine",
]) {
  assert.ok(exportNames.has(req), `Missing expected Wasm export '${req}'`);
}

const decBytes = fs.readFileSync(decWasmPath);
const decModule = new WebAssembly.Module(decBytes);
const decImports = WebAssembly.Module.imports(decModule);
assert.equal(
  decImports.length,
  0,
  `Unexpected Wasm imports found in osg_decisions.wasm: ${JSON.stringify(decImports)}`,
);
const decExports = new Set(WebAssembly.Module.exports(decModule).map((e) => e.name));
for (const req of [
  "memory",
  "alloc",
  "dealloc",
  "verify_notarization_abi",
  "verify_portal_facts_abi",
  "evaluate_auto_judgment_abi",
  "replay_decision_ledger_abi",
]) {
  assert.ok(decExports.has(req), `Missing expected decisions Wasm export '${req}'`);
}

const bundleObj = JSON.parse(fs.readFileSync(bundlePath, "utf-8"));
assert.equal(bundleObj.bundle_format_version, "0.1");
const fileKeys = Object.keys(bundleObj.files).sort();
assert.deepEqual(fileKeys, [
  "constants_jsonl",
  "evidence_jsonl",
  "forks_jsonl",
  "jurisdiction_json",
  "provisions_jsonl",
  "rule_json",
  "versions",
]);

const decPack = JSON.parse(fs.readFileSync(decPackPath, "utf-8"));
assert.equal(decPack.pack_format_version, "0.1");
assert.deepEqual(Object.keys(decPack.scenarios).sort(), [
  "auto_l5",
  "court_escalation",
  "notarization_nitro",
  "rito_challenge",
]);

console.log(
  `IMPORT_TEST_PASS engine_imports=0 decisions_imports=0 exports=${JSON.stringify(
    exportsList.map((e) => `${e.name}:${e.kind}`),
  )}`,
);

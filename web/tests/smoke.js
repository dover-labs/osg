import { loadEngine } from "../dist/index.js";

const UTOPIA_CASES = [
  [{ entity_class: "standard", license_tags: ["custody"], risk_band: "normal" }, "2026-03-15", "75000.00"],
  [{ entity_class: "standard", license_tags: ["custody"], risk_band: "normal" }, "2026-08-01", "135000.00"],
  [{ entity_class: "standard", license_tags: ["custody"], risk_band: "normal" }, "2027-02-01", "125000.00"],
  [{ entity_class: "exempt" }, "2026-07-01", "110000.00"],
  [{ entity_class: "exempt" }, "2027-01-01", "100000.00"],
];

const statusEl = document.getElementById("status");
const listEl = document.getElementById("results");

let engine = null;

async function init() {
  const [wasmResp, bundleResp] = await Promise.all([
    fetch("../dist/osg_engine.wasm"),
    fetch("../dist/utopia.bundle.json"),
  ]);
  const [wasmBytes, bundleBytes] = await Promise.all([
    wasmResp.arrayBuffer(),
    bundleResp.arrayBuffer(),
  ]);
  engine = await loadEngine(wasmBytes, bundleBytes);
  statusEl.textContent = `Loaded (bundle ${engine.bundleFormatVersion}, sha256=${engine.bundleSha256.slice(0, 12)})`;
  window.__smokeReady = true;
}

window.__runUtopiaSuite = function runUtopiaSuite() {
  const failures = [];
  listEl.replaceChildren();
  for (let i = 0; i < UTOPIA_CASES.length; i += 1) {
    const [facts, date, expected] = UTOPIA_CASES[i];
    const out = engine.evaluate({ facts, date });
    const actual =
      out.ok && !out.result.ghost && out.result.working_answer
        ? out.result.working_answer.required_bond_crd
        : null;
    const ok = out.ok && actual === expected;
    const li = document.createElement("li");
    li.dataset.index = String(i + 1);
    li.dataset.match = ok ? "true" : "false";
    li.textContent = `#${i + 1} (${date}): expected=${expected} actual=${actual} ${ok ? "PASS" : "FAIL"}`;
    listEl.appendChild(li);
    if (!ok) {
      failures.push({ index: i + 1, date, expected, actual, out });
    }
  }
  statusEl.textContent =
    failures.length === 0 ? "ALL_PASS" : `FAILED_${failures.length}`;
  return {
    total: UTOPIA_CASES.length,
    passed: UTOPIA_CASES.length - failures.length,
    failures,
    bundleSha256: engine.bundleSha256,
    bundleFormatVersion: engine.bundleFormatVersion,
  };
};

init().catch((err) => {
  statusEl.textContent = `INIT_ERROR: ${err}`;
  window.__smokeError = String(err);
});

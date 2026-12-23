import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { performance } from "node:perf_hooks";
import { fileURLToPath, pathToFileURL } from "node:url";
import zlib from "node:zlib";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "..", "..");
const distDir = process.env.OSG_DIST_DIR || path.join(repoRoot, "web", "dist");
const utopiaDir = path.join(repoRoot, "engine", "tests", "fixtures", "utopia");
const jurPath = path.join(utopiaDir, "jurisdiction.json");
const wasmPath = path.join(distDir, "osg_engine.wasm");
const bundlePath = path.join(distDir, "utopia.bundle.json");

const { EngineLoadError, loadEngine, tryLoadEngine } = await import(
  pathToFileURL(path.join(distDir, "index.js")).href
);

const UTOPIA_PRESETS = [
  {
    name: "Standard",
    facts: { entity_class: "standard", license_tags: ["custody"], risk_band: "normal" },
    date: "2026-03-15",
    overrides: null,
    expectedGhost: false,
    expectedWorking: "75000.00",
    expectedComputed: "75000.00",
  },
  {
    name: "Exempt",
    facts: { entity_class: "exempt", license_tags: ["custody"], risk_band: "normal" },
    date: "2026-03-15",
    overrides: null,
    expectedGhost: true,
    expectedWorking: null,
    expectedComputed: null,
  },
  {
    name: "Act Beta",
    facts: { entity_class: "standard", license_tags: ["custody"], risk_band: "normal" },
    date: "2026-08-01",
    overrides: null,
    expectedGhost: false,
    expectedWorking: "135000.00",
    expectedComputed: "135000.00",
  },
  {
    name: "Act Gamma",
    facts: { entity_class: "standard", license_tags: ["custody"], risk_band: "normal" },
    date: "2027-02-01",
    overrides: null,
    expectedGhost: false,
    expectedWorking: "125000.00",
    expectedComputed: "125000.00",
  },
  {
    name: "Proposed Act Beta",
    facts: { entity_class: "standard", license_tags: ["custody"], risk_band: "normal" },
    date: "2026-03-15",
    overrides: { proposal_acts: ["act_beta_2026"] },
    expectedGhost: true,
    expectedWorking: null,
    expectedComputed: "135000.00",
  },
];

const ERROR_PREFIX_TO_KIND = [
  ["non-integer JSON number token is forbidden: ", "non_integer_json_number"],
  ["JSON parse error: ", "json_parse"],
  ["invalid rule: ", "invalid_rule"],
  ["invalid data: ", "invalid_data"],
  ["invalid date: ", "invalid_date"],
  ["invalid number: ", "invalid_number"],
  ["invalid input: ", "invalid_input"],
  ["invalid override: ", "invalid_override"],
  ["binding '", "cyclic_or_forward_binding"],
  ["unknown binding reference: ", "unknown_binding"],
  ["unknown constant: ", "unknown_constant"],
  ["unknown fork: ", "unknown_fork"],
  ["unknown branch '", "unknown_branch"],
  ["no version diff effect_start found for target '", "unknown_version_target"],
  ["unit mismatch between '", "unit_mismatch"],
  ["type mismatch: ", "type_mismatch"],
  ["non-exact product (", "non_exact_division"],
  ["arithmetic overflow: ", "arithmetic_overflow"],
  ["lookup key not found: ", "lookup_miss"],
  ["schedule matched no step: ", "schedule_miss"],
  ["evaluation error: ", "evaluation"],
];

function findCliBinary() {
  if (process.env.OSG_ENGINE_BIN && fs.existsSync(process.env.OSG_ENGINE_BIN)) {
    return process.env.OSG_ENGINE_BIN;
  }
  const exe = process.platform === "win32" ? "osg-engine.exe" : "osg-engine";
  const targetRoot = process.env.CARGO_TARGET_DIR || path.join(repoRoot, "engine", "target");
  const binPath = path.join(targetRoot, "release", exe);
  if (!fs.existsSync(binPath)) {
    execFileSync(
      "cargo",
      [
        "build",
        "--release",
        "--locked",
        "--manifest-path",
        path.join(repoRoot, "engine", "Cargo.toml"),
      ],
      { stdio: "inherit" },
    );
  }
  return binPath;
}

function buildUtopiaGridCases() {
  const entities = [null, "standard", "exempt"];
  const tagSets = [[], ["custody"], ["custody", "clearing"], ["custody", "clearing", "settlement"]];
  const risks = ["normal", "high"];
  const dates = [
    "2023-12-31",
    "2024-01-01",
    "2025-05-01",
    "2026-03-15",
    "2026-06-01",
    "2026-08-01",
    "2027-01-01",
    "2027-02-01",
  ];
  const overrideList = [
    {},
    { proposal_acts: ["act_beta_2026"] },
    { proposal_acts: ["act_gamma_2027"] },
    { forks: { U01_bond_multiplier: "full_rate" } },
    { forks: { U01_bond_multiplier: "reduced_rate" } },
    { constants: { base_bond_crd: "120000.00" } },
  ];

  const cases = [];
  for (const entity of entities) {
    for (const tags of tagSets) {
      for (const risk of risks) {
        const facts = { license_tags: tags, risk_band: risk };
        if (entity !== null) {
          facts.entity_class = entity;
        }
        for (const date of dates) {
          cases.push(JSON.stringify({ facts, date, overrides: {} }));
        }
      }
    }
  }
  for (const ov of overrideList) {
    for (const date of ["2026-03-15", "2026-07-01", "2027-02-01"]) {
      cases.push(
        JSON.stringify({
          facts: { entity_class: "standard", license_tags: ["custody"], risk_band: "normal" },
          date,
          overrides: ov,
        }),
      );
    }
  }
  return cases;
}

function computeBundleSha256Node(files) {
  const h = crypto.createHash("sha256");
  const nul = Buffer.from([0x00]);
  const feed = (name, content) => {
    h.update(Buffer.from(name, "utf-8"));
    h.update(nul);
    h.update(Buffer.from(content, "utf-8"));
    h.update(nul);
  };
  feed("jurisdiction.json", files.jurisdiction_json);
  feed("rule.json", files.rule_json);
  feed("constants.jsonl", files.constants_jsonl);
  feed("forks.jsonl", files.forks_jsonl);
  feed("evidence.jsonl", files.evidence_jsonl);
  feed("provisions.jsonl", files.provisions_jsonl);
  for (const v of files.versions) {
    h.update(Buffer.from("versions/", "utf-8"));
    h.update(Buffer.from(v.name, "utf-8"));
    h.update(nul);
    h.update(Buffer.from(v.content, "utf-8"));
    h.update(nul);
  }
  return h.digest("hex");
}

const MAX_SAFE = 9007199254740991n;
function assertAllJsonNumbersSafeIntegers(jsonText, label) {
  let i = 0;
  const n = jsonText.length;
  let numbersSeen = 0;
  while (i < n) {
    const ch = jsonText.charCodeAt(i);
    if (ch === 34) {
      i += 1;
      while (i < n) {
        const c = jsonText.charCodeAt(i);
        if (c === 92) {
          i += 2;
        } else if (c === 34) {
          i += 1;
          break;
        } else {
          i += 1;
        }
      }
    } else if (ch === 45 || (ch >= 48 && ch <= 57)) {
      const start = i;
      i += 1;
      let fractional = false;
      while (i < n) {
        const c = jsonText.charCodeAt(i);
        if (c >= 48 && c <= 57) {
          i += 1;
        } else if (c === 46 || c === 101 || c === 69 || c === 43 || c === 45) {
          fractional = true;
          i += 1;
        } else {
          break;
        }
      }
      const tok = jsonText.slice(start, i);
      assert.equal(
        fractional,
        false,
        `${label}: fractional or exponent JSON number token '${tok}' found in result`,
      );
      const val = BigInt(tok);
      const absVal = val < 0n ? -val : val;
      assert.ok(absVal <= MAX_SAFE, `${label}: JSON number '${tok}' exceeds 2^53 - 1`);
      numbersSeen += 1;
    } else {
      i += 1;
    }
  }
  return numbersSeen;
}

function parseCliError(stderrText) {
  const line = stderrText.trim();
  assert.ok(line.startsWith("error: "), `Unexpected CLI stderr format: ${line}`);
  const message = line.slice("error: ".length);
  for (const [prefix, kind] of ERROR_PREFIX_TO_KIND) {
    if (message.startsWith(prefix)) {
      return { kind, message };
    }
  }
  throw new Error(`Could not classify CLI error message: ${message}`);
}

function mulberry32(seed) {
  let a = seed >>> 0;
  return function next() {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function readRawWasmFrame(exports, outPtr) {
  const outLen = exports.last_output_len() >>> 0;
  assert.ok(outLen >= 1, "wasm output frame cannot be empty");
  const view = new Uint8Array(exports.memory.buffer, outPtr >>> 0, outLen);
  const status = view[0];
  const payload = new TextDecoder("utf-8", { fatal: true }).decode(view.subarray(1));
  return { status, payload };
}

async function main() {
  const wasmBytes = fs.readFileSync(wasmPath);
  const bundleBytes = fs.readFileSync(bundlePath);
  const bundleObj = JSON.parse(bundleBytes.toString("utf-8"));

  const nodeSha256 = computeBundleSha256Node(bundleObj.files);
  assert.equal(nodeSha256, bundleObj.sha256);

  const loadStart = performance.now();
  const engine = await loadEngine(wasmBytes, bundleBytes);
  const loadMs = performance.now() - loadStart;

  assert.equal(engine.bundleSha256, nodeSha256);
  assert.equal(engine.bundleFormatVersion, "0.1");

  const allValidLines = buildUtopiaGridCases();
  const cliBin = findCliBinary();
  const cliBatch = spawnSync(
    cliBin,
    ["batch", "--slice", utopiaDir, "--jurisdiction", jurPath],
    {
      input: allValidLines.join("\n") + "\n",
      encoding: "utf-8",
      maxBuffer: 128 * 1024 * 1024,
    },
  );
  assert.equal(
    cliBatch.status,
    0,
    `CLI batch failed (exit ${cliBatch.status}): ${cliBatch.stderr}`,
  );
  const cliOutputs = cliBatch.stdout.split(/\r?\n/).filter((ln) => ln.trim().length > 0);
  assert.equal(cliOutputs.length, allValidLines.length);

  const evalDurationsMs = [];
  let totalNumbersChecked = 0;

  for (let i = 0; i < allValidLines.length; i += 1) {
    const req = JSON.parse(allValidLines[i]);
    const factsJson = JSON.stringify(req.facts ?? {});
    const overridesJson =
      req.overrides && Object.keys(req.overrides).length > 0
        ? JSON.stringify(req.overrides)
        : null;

    const t0 = performance.now();
    const out = engine.evaluateRaw({ factsJson, date: req.date, overridesJson });
    evalDurationsMs.push(performance.now() - t0);

    assert.equal(out.ok, true, `Parity case #${i + 1} failed in Wasm: ${JSON.stringify(out)}`);
    assert.equal(out.json, cliOutputs[i], `Byte-for-byte mismatch on case #${i + 1}`);
    totalNumbersChecked += assertAllJsonNumbersSafeIntegers(out.json, `case #${i + 1}`);
  }

  for (const preset of UTOPIA_PRESETS) {
    const res = engine.evaluate({
      facts: preset.facts,
      date: preset.date,
      overrides: preset.overrides,
    });
    assert.equal(res.ok, true, `Preset ${preset.name} failed`);
    assert.equal(res.result.ghost, preset.expectedGhost);
    const actualWorking = res.result.working_answer?.required_bond_crd ?? null;
    const actualComputed = res.result.computed?.required_bond_crd ?? null;
    assert.equal(actualWorking, preset.expectedWorking, `Preset ${preset.name} working_answer`);
    assert.equal(actualComputed, preset.expectedComputed, `Preset ${preset.name} computed`);
  }

  const strFactsErr = engine.evaluate({ facts: "{bad", date: "2026-03-15" });
  assert.equal(strFactsErr.ok, false);
  assert.equal(strFactsErr.error.kind, "invalid_input");
  const strOvErr = engine.evaluate({ facts: {}, date: "2026-03-15", overrides: "{}" });
  assert.equal(strOvErr.ok, false);
  assert.equal(strOvErr.error.kind, "invalid_input");

  const cliErrorCases = [
    {
      name: "malformed_json",
      cliArgs: ["--date", "2026-03-15", "--facts", "{bad"],
      callWasm: () => engine.evaluateRaw({ factsJson: "{bad", date: "2026-03-15" }),
    },
    {
      name: "unknown_input_field",
      cliArgs: ["--date", "2026-03-15", "--facts", '{"unknown_field_xyz":true}'],
      callWasm: () => engine.evaluate({ facts: { unknown_field_xyz: true }, date: "2026-03-15" }),
    },
    {
      name: "malformed_date",
      cliArgs: ["--date", "2026-13-99", "--facts", "{}"],
      callWasm: () => engine.evaluate({ facts: {}, date: "2026-13-99" }),
    },
    {
      name: "unknown_proposal_act",
      cliArgs: [
        "--date",
        "2026-03-15",
        "--facts",
        "{}",
        "--overrides",
        '{"proposal_acts":["unknown_act_9999"]}',
      ],
      callWasm: () =>
        engine.evaluate({
          facts: {},
          date: "2026-03-15",
          overrides: { proposal_acts: ["unknown_act_9999"] },
        }),
    },
    {
      name: "unversioned_proposal_act",
      cliArgs: [
        "--date",
        "2026-03-15",
        "--facts",
        "{}",
        "--overrides",
        '{"proposal_acts":["act_alpha_2025"]}',
      ],
      callWasm: () =>
        engine.evaluate({
          facts: {},
          date: "2026-03-15",
          overrides: { proposal_acts: ["act_alpha_2025"] },
        }),
    },
  ];

  for (const ec of cliErrorCases) {
    const cliErrRun = spawnSync(
      cliBin,
      ["eval", "--slice", utopiaDir, "--jurisdiction", jurPath, ...ec.cliArgs],
      { encoding: "utf-8" },
    );
    assert.notEqual(cliErrRun.status, 0, `CLI unexpectedly succeeded for '${ec.name}'`);
    const cliErr = parseCliError(cliErrRun.stderr);
    const wasmErr = ec.callWasm();
    assert.equal(wasmErr.ok, false, `Wasm unexpectedly succeeded for '${ec.name}'`);
    assert.equal(wasmErr.error.kind, cliErr.kind);
    assert.equal(wasmErr.error.message, cliErr.message);

    const probe = engine.evaluate({
      facts: { entity_class: "standard", license_tags: ["custody"], risk_band: "normal" },
      date: "2026-03-15",
    });
    assert.equal(probe.ok, true);
    assert.equal(probe.result.working_answer.required_bond_crd, "75000.00");
  }

  const badHashObj = structuredClone(bundleObj);
  badHashObj.sha256 = "0".repeat(64);
  const badHashRes = await tryLoadEngine(wasmBytes, JSON.stringify(badHashObj));
  assert.equal(badHashRes.ok, false);
  assert.equal(badHashRes.error.kind, "bundle_hash_mismatch");

  const truncatedBytes = bundleBytes.subarray(0, Math.floor(bundleBytes.length / 2));
  const truncRes = await tryLoadEngine(wasmBytes, truncatedBytes);
  assert.equal(truncRes.ok, false);
  assert.equal(truncRes.error.kind, "invalid_bundle");

  const badVerObj = structuredClone(bundleObj);
  badVerObj.bundle_format_version = "9.9";
  const badVerRes = await tryLoadEngine(wasmBytes, JSON.stringify(badVerObj));
  assert.equal(badVerRes.ok, false);
  assert.equal(badVerRes.error.kind, "unsupported_bundle_version");

  await assert.rejects(
    () => loadEngine(wasmBytes, JSON.stringify(badHashObj)),
    (err) => err instanceof EngineLoadError && err.kind === "bundle_hash_mismatch",
  );

  const rawInst = (await WebAssembly.instantiate(wasmBytes, {})).instance;
  const rawExp = rawInst.exports;
  const bPtr = rawExp.alloc_input(bundleBytes.length) >>> 0;
  new Uint8Array(rawExp.memory.buffer, bPtr, bundleBytes.length).set(bundleBytes);
  const loadOutPtr = rawExp.load_engine(bPtr, bundleBytes.length) >>> 0;
  const loadFrame = readRawWasmFrame(rawExp, loadOutPtr);
  assert.equal(loadFrame.status, 0x00);
  const rawHandle = JSON.parse(loadFrame.payload).handle >>> 0;

  const callRawBytes = (h, bytes) => {
    const p = rawExp.alloc_input(bytes.length) >>> 0;
    if (bytes.length > 0) {
      new Uint8Array(rawExp.memory.buffer, p, bytes.length).set(bytes);
    }
    const op = rawExp.evaluate(h, p, bytes.length) >>> 0;
    return readRawWasmFrame(rawExp, op);
  };

  const unkH = callRawBytes(
    999999,
    Buffer.from('{"facts_json":"{}","date":"2026-03-15","overrides_json":null}'),
  );
  assert.equal(unkH.status, 0x01);
  assert.equal(JSON.parse(unkH.payload).kind, "invalid_handle");

  const badUtf8 = callRawBytes(rawHandle, new Uint8Array([0xff, 0xfe, 0x80, 0xc0]));
  assert.equal(badUtf8.status, 0x01);
  assert.equal(JSON.parse(badUtf8.payload).kind, "invalid_utf8");

  const emptyReq = callRawBytes(rawHandle, new Uint8Array(0));
  assert.equal(emptyReq.status, 0x01);
  assert.equal(JSON.parse(emptyReq.payload).kind, "invalid_request");

  const oobPtr = rawExp.evaluate(rawHandle, 0x7fff0000, 64) >>> 0;
  const oobFrame = readRawWasmFrame(rawExp, oobPtr);
  assert.equal(oobFrame.status, 0x01);
  assert.equal(JSON.parse(oobFrame.payload).kind, "invalid_buffer");

  const FUZZ_SEED = 0x57a7e001;
  const FUZZ_COUNT = 10_000;
  const rng = mulberry32(FUZZ_SEED);
  const encoder = new TextEncoder();

  for (let k = 0; k < FUZZ_COUNT; k += 1) {
    const mode = k % 5;
    let frame;
    if (mode === 0) {
      const len = 1 + Math.floor(rng() * 48);
      const buf = new Uint8Array(len);
      for (let j = 0; j < len; j += 1) {
        buf[j] = Math.floor(rng() * 256);
      }
      frame = callRawBytes(rawHandle, buf);
    } else if (mode === 1) {
      const samples = [
        "{",
        "[]",
        '{"facts_json": 123, "date": "2026-03-15"}',
        '{"facts_json": "{}", "date": "bad-date", "extra": 1}',
        '{"facts_json": "{unclosed", "date": "2026-03-15"}',
        '{"facts_json": "{\\"x\\": 1.5}", "date": "2026-03-15"}',
      ];
      const s = samples[Math.floor(rng() * samples.length)];
      const cut = Math.max(0, Math.floor(rng() * (s.length + 1)));
      frame = callRawBytes(rawHandle, encoder.encode(s.slice(0, cut)));
    } else if (mode === 2) {
      const badFacts = [
        "{bad",
        '{"entity_class": 123}',
        '{"unknown_k_' + k + '": true}',
        '{"entity_class": "z"}',
        '{"risk_band": 1.5}',
      ][k % 5];
      frame = callRawBytes(
        rawHandle,
        encoder.encode(
          JSON.stringify({ facts_json: badFacts, date: "2026-03-15", overrides_json: null }),
        ),
      );
    } else if (mode === 3) {
      const badDate = k % 2 === 0 ? `2026-${13 + (k % 80)}-99` : "not-a-date";
      const badOv = k % 2 === 0 ? null : JSON.stringify({ proposal_acts: [`no_such_act_${k}`] });
      frame = callRawBytes(
        rawHandle,
        encoder.encode(
          JSON.stringify({ facts_json: "{}", date: badDate, overrides_json: badOv }),
        ),
      );
    } else {
      frame = callRawBytes(
        100 + (k % 500),
        encoder.encode('{"facts_json":"{}","date":"2026-03-15","overrides_json":null}'),
      );
    }
    assert.equal(frame.status, 0x01, `Garbled request #${k} unexpectedly succeeded`);
    const parsedErr = JSON.parse(frame.payload);
    assert.equal(typeof parsedErr.kind, "string");
    assert.equal(typeof parsedErr.message, "string");
  }

  const afterFuzz = callRawBytes(
    rawHandle,
    encoder.encode(
      '{"facts_json":"{\\"entity_class\\":\\"standard\\",\\"license_tags\\":[\\"custody\\"]}","date":"2026-03-15","overrides_json":null}',
    ),
  );
  assert.equal(afterFuzz.status, 0x00);
  assert.equal(JSON.parse(afterFuzz.payload).working_answer.required_bond_crd, "75000.00");

  assert.equal(rawExp.free_engine(rawHandle), 1);
  const disposedRes = callRawBytes(
    rawHandle,
    encoder.encode('{"facts_json":"{}","date":"2026-03-15","overrides_json":null}'),
  );
  assert.equal(disposedRes.status, 0x01);
  assert.equal(JSON.parse(disposedRes.payload).kind, "invalid_handle");

  const memEngine = await loadEngine(wasmBytes, bundleBytes);
  const warmupProfiles = [
    {
      facts: { entity_class: "standard", license_tags: ["custody", "clearing"], risk_band: "high" },
      date: "2026-03-15",
    },
    { facts: { entity_class: "exempt" }, date: "2026-08-01" },
    { facts: { entity_class: "standard", license_tags: ["custody"] }, date: "2027-02-01" },
  ];
  for (let w = 0; w < 500; w += 1) {
    const r = memEngine.evaluate(warmupProfiles[w % warmupProfiles.length]);
    assert.equal(r.ok, true);
  }
  const memBefore = memEngine.wasmMemoryByteLength;
  const MEM_ITERS = 50_000;
  for (let m = 0; m < MEM_ITERS; m += 1) {
    const r = memEngine.evaluate(warmupProfiles[m % warmupProfiles.length]);
    assert.equal(r.ok, true);
  }
  const memAfter = memEngine.wasmMemoryByteLength;
  assert.equal(
    memAfter,
    memBefore,
    `Linear memory grew during ${MEM_ITERS} evaluations: before=${memBefore}, after=${memAfter}`,
  );
  memEngine.dispose();
  engine.dispose();

  evalDurationsMs.sort((a, b) => a - b);
  const mid = Math.floor(evalDurationsMs.length / 2);
  const medianEvalMs =
    evalDurationsMs.length % 2 === 0
      ? (evalDurationsMs[mid - 1] + evalDurationsMs[mid]) / 2
      : evalDurationsMs[mid];

  console.log(
    `PARITY_TEST_PASS total_valid_cases=${allValidLines.length} presets=${UTOPIA_PRESETS.length} ` +
      `cli_error_cases=${cliErrorCases.length} bundle_error_cases=3 garbled_requests=${FUZZ_COUNT} ` +
      `memory_test_evals=${MEM_ITERS} memory_before_bytes=${memBefore} memory_after_bytes=${memAfter} ` +
      `safe_json_numbers_checked=${totalNumbersChecked} load_ms=${loadMs.toFixed(2)} median_eval_ms=${medianEvalMs.toFixed(4)}`,
  );

  for (const fname of ["osg_engine.wasm", "index.js", "index.d.ts", "utopia.bundle.json"]) {
    const raw = fs.readFileSync(path.join(distDir, fname));
    const sha = crypto.createHash("sha256").update(raw).digest("hex");
    const gz = zlib.gzipSync(raw, { level: 9 });
    console.log(
      `ARTIFACT name=${fname} bytes=${raw.length} gzip_bytes=${gz.length} sha256=${sha}`,
    );
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});

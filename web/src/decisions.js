// SPDX-License-Identifier: Apache-2.0

const STATUS_OK = 0x00;
const STATUS_ERR = 0x01;

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", { fatal: true });

const fail = (kind, message) => ({ ok: false, error: { kind, message } });

export class DecisionsLoadError extends Error {
  constructor(error) {
    super(error.message);
    this.name = "DecisionsLoadError";
    this.kind = error.kind;
    this.error = { kind: error.kind, message: error.message };
  }
}

function isPlainObject(value) {
  if (value === null || typeof value !== "object" || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function toUint8Array(input, label) {
  if (input instanceof Uint8Array) return input;
  if (input instanceof ArrayBuffer) return new Uint8Array(input);
  if (ArrayBuffer.isView(input)) {
    return new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
  }
  return { invalid: `${label} must be a BufferSource` };
}

async function instantiateModule(wasmBytes) {
  if (wasmBytes instanceof WebAssembly.Module) {
    return WebAssembly.instantiate(wasmBytes, {});
  }
  const raw = toUint8Array(wasmBytes, "wasmBytes");
  if (raw.invalid) return { invalid: raw.invalid };
  return (await WebAssembly.instantiate(raw, {})).instance;
}

const REQUIRED_EXPORTS = [
  "memory",
  "alloc",
  "dealloc",
  "verify_notarization_abi",
  "verify_model_proof_abi",
  "verify_portal_facts_abi",
  "evaluate_auto_judgment_abi",
  "replay_decision_ledger_abi",
  "evaluate_antidrift_rift_abi",
  "evaluate_postnorm_abi",
  "simulate_amendment_abi",
];

export async function tryLoadDecisions(wasmBytes) {
  let instance;
  try {
    instance = await instantiateModule(wasmBytes);
  } catch (err) {
    return fail("wasm_trap", `failed to instantiate decisions wasm module: ${err}`);
  }
  if (instance.invalid) return fail("invalid_input", instance.invalid);

  const { exports } = instance;
  for (const name of REQUIRED_EXPORTS) {
    if (!(name in exports)) {
      return fail("invalid_wasm", `decisions wasm module missing required export: ${name}`);
    }
  }

  let poisoned = false;

  function invokeRaw(fnName, rawBytes) {
    if (poisoned) {
      return fail(
        "wasm_trap",
        "decisions wasm instance trapped and is no longer usable; call loadDecisions to create a new instance",
      );
    }
    const len = rawBytes.length >>> 0;
    let ptr = 0;
    let packed = 0n;
    try {
      ptr = exports.alloc(len) >>> 0;
      if (len > 0) new Uint8Array(exports.memory.buffer, ptr, len).set(rawBytes);
      packed = exports[fnName](ptr, len);
      exports.dealloc(ptr, len);
    } catch (err) {
      poisoned = true;
      return fail("wasm_trap", `wasm trapped during ${fnName}: ${err}`);
    }

    const outPtr = Number((packed >> 32n) & 0xffffffffn) >>> 0;
    const outLen = Number(packed & 0xffffffffn) >>> 0;
    if (outLen === 0) return fail("evaluation", "wasm module returned an empty output buffer");
    const view = new Uint8Array(exports.memory.buffer, outPtr, outLen);
    const status = view[0];
    let payloadText;
    try {
      payloadText = textDecoder.decode(view.subarray(1));
    } catch (err) {
      return fail("invalid_utf8", `wasm output was not valid UTF-8: ${err}`);
    }
    if (status === STATUS_OK) return { ok: true, json: payloadText };
    if (status === STATUS_ERR) {
      try {
        const parsed = JSON.parse(payloadText);
        if (parsed && typeof parsed.kind === "string" && typeof parsed.message === "string") {
          return fail(parsed.kind, parsed.message);
        }
      } catch {
        // Non-JSON error payload falls through below.
      }
      return fail("evaluation", payloadText || "unknown decisions error");
    }
    return fail("evaluation", `unexpected wasm output status byte: ${status}`);
  }

  function invokeObject(fnName, request) {
    if (!isPlainObject(request)) {
      return fail("invalid_input", "request must be a plain object");
    }
    let encoded;
    try {
      encoded = textEncoder.encode(JSON.stringify(request));
    } catch (err) {
      return fail("invalid_input", `failed to serialize request: ${err}`);
    }
    const raw = invokeRaw(fnName, encoded);
    if (!raw.ok) return raw;
    try {
      return { ok: true, result: JSON.parse(raw.json) };
    } catch (err) {
      return fail("evaluation", `failed to parse decisions JSON result: ${err}`);
    }
  }

  function invokeJsonString(fnName, jsonText) {
    if (typeof jsonText !== "string") {
      return fail("invalid_input", "raw request must be a JSON string");
    }
    return invokeRaw(fnName, textEncoder.encode(jsonText));
  }

  const runtime = {
    get wasmMemoryByteLength() {
      return exports.memory.buffer.byteLength;
    },
    verifyNotarization(request) {
      return invokeObject("verify_notarization_abi", request);
    },
    verifyNotarizationRaw(jsonText) {
      return invokeJsonString("verify_notarization_abi", jsonText);
    },
    verifyModelProof(request) {
      return invokeObject("verify_model_proof_abi", request);
    },
    verifyModelProofRaw(jsonText) {
      return invokeJsonString("verify_model_proof_abi", jsonText);
    },
    verifyPortalFacts(request) {
      return invokeObject("verify_portal_facts_abi", request);
    },
    verifyPortalFactsRaw(jsonText) {
      return invokeJsonString("verify_portal_facts_abi", jsonText);
    },
    evaluateAutoJudgment(request) {
      return invokeObject("evaluate_auto_judgment_abi", request);
    },
    evaluateAutoJudgmentRaw(jsonText) {
      return invokeJsonString("evaluate_auto_judgment_abi", jsonText);
    },
    replayDecisionLedger(request) {
      return invokeObject("replay_decision_ledger_abi", request);
    },
    replayDecisionLedgerRaw(jsonText) {
      return invokeJsonString("replay_decision_ledger_abi", jsonText);
    },
    evaluateAntiDriftRift(request) {
      return invokeObject("evaluate_antidrift_rift_abi", request);
    },
    evaluateAntiDriftRiftRaw(jsonText) {
      return invokeJsonString("evaluate_antidrift_rift_abi", jsonText);
    },
    evaluatePostNorm(request) {
      return invokeObject("evaluate_postnorm_abi", request);
    },
    evaluatePostNormRaw(jsonText) {
      return invokeJsonString("evaluate_postnorm_abi", jsonText);
    },
    simulateAmendment(request) {
      return invokeObject("simulate_amendment_abi", request);
    },
    simulateAmendmentRaw(jsonText) {
      return invokeJsonString("simulate_amendment_abi", jsonText);
    },
  };

  return { ok: true, decisions: runtime };
}

export async function loadDecisions(wasmBytes) {
  const outcome = await tryLoadDecisions(wasmBytes);
  if (!outcome.ok) throw new DecisionsLoadError(outcome.error);
  return outcome.decisions;
}

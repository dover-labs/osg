const STATUS_OK = 0x00;
const STATUS_ERR = 0x01;

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", { fatal: true });

const fail = (kind, message) => ({ ok: false, error: { kind, message } });

export class EngineLoadError extends Error {
  constructor(error) {
    super(error.message);
    this.name = "EngineLoadError";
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
  if (typeof input === "string") return textEncoder.encode(input);
  if (input instanceof Uint8Array) return input;
  if (input instanceof ArrayBuffer) return new Uint8Array(input);
  if (ArrayBuffer.isView(input)) return new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
  return { invalid: `${label} must be a BufferSource${label === "bundleBytes" ? " or string" : ""}` };
}

function readFramedOutput(exports, outPtr) {
  const outLen = exports.last_output_len() >>> 0;
  if (outLen === 0) return fail("evaluation", "wasm module returned an empty output buffer");
  const view = new Uint8Array(exports.memory.buffer, outPtr >>> 0, outLen);
  const status = view[0];
  let payloadText;
  try {
    payloadText = textDecoder.decode(view.subarray(1));
  } catch (err) {
    return fail("invalid_utf8", `wasm output was not valid UTF-8: ${err}`);
  }
  if (status === STATUS_OK) return { ok: true, text: payloadText };
  if (status === STATUS_ERR) {
    try {
      const parsed = JSON.parse(payloadText);
      if (parsed && typeof parsed.kind === "string" && typeof parsed.message === "string") {
        return fail(parsed.kind, parsed.message);
      }
    } catch {
      // Non-JSON error payload falls through below.
    }
    return fail("evaluation", payloadText || "unknown engine error");
  }
  return fail("evaluation", `unexpected wasm output status byte: ${status}`);
}

function writeGuestInput(exports, bytes) {
  const len = bytes.length >>> 0;
  const ptr = exports.alloc_input(len) >>> 0;
  if (len > 0) new Uint8Array(exports.memory.buffer, ptr, len).set(bytes);
  return { ptr, len };
}

async function instantiateModule(wasmBytes) {
  if (wasmBytes instanceof WebAssembly.Module) {
    return WebAssembly.instantiate(wasmBytes, {});
  }
  const raw = toUint8Array(wasmBytes, "wasmBytes");
  if (raw.invalid) return { invalid: raw.invalid };
  return (await WebAssembly.instantiate(raw, {})).instance;
}

export async function tryLoadEngine(wasmBytes, bundleBytes) {
  const bundleRaw = toUint8Array(bundleBytes, "bundleBytes");
  if (bundleRaw.invalid) return fail("invalid_bundle", bundleRaw.invalid);

  let instance;
  try {
    instance = await instantiateModule(wasmBytes);
  } catch (err) {
    return fail("wasm_trap", `failed to instantiate wasm module: ${err}`);
  }
  if (instance.invalid) return fail("invalid_input", instance.invalid);

  const { exports } = instance;
  let poisoned = false;
  let loadFrame;
  try {
    const { ptr, len } = writeGuestInput(exports, bundleRaw);
    loadFrame = readFramedOutput(exports, exports.load_engine(ptr, len) >>> 0);
  } catch (err) {
    poisoned = true;
    return fail("wasm_trap", `wasm trapped during loadEngine: ${err}`);
  }
  if (!loadFrame.ok) return { ok: false, error: loadFrame.error };

  let loadMeta;
  try {
    loadMeta = JSON.parse(loadFrame.text);
  } catch (err) {
    return fail("evaluation", `failed to parse load metadata: ${err}`);
  }

  const handle = loadMeta.handle >>> 0;
  const bundleSha256 = String(loadMeta.bundle_sha256);
  const bundleFormatVersion = String(loadMeta.bundle_format_version);
  let disposed = false;

  function evalEnvelope(factsJson, date, overridesJson) {
    if (poisoned) {
      return fail(
        "wasm_trap",
        "wasm instance trapped and is no longer usable; call loadEngine to create a new instance",
      );
    }
    if (typeof date !== "string") {
      return fail("invalid_date", "date must be an ISO YYYY-MM-DD string");
    }
    const reqBytes = textEncoder.encode(
      JSON.stringify({ facts_json: factsJson, date, overrides_json: overridesJson }),
    );
    try {
      const { ptr, len } = writeGuestInput(exports, reqBytes);
      const frame = readFramedOutput(exports, exports.evaluate(handle, ptr, len) >>> 0);
      return frame.ok ? { ok: true, json: frame.text } : { ok: false, error: frame.error };
    } catch (err) {
      poisoned = true;
      return fail("wasm_trap", `wasm trapped during evaluate: ${err}`);
    }
  }

  const engine = {
    get bundleSha256() {
      return bundleSha256;
    },
    get bundleFormatVersion() {
      return bundleFormatVersion;
    },
    get wasmMemoryByteLength() {
      return exports.memory.buffer.byteLength;
    },
    evaluate(request) {
      if (!isPlainObject(request)) {
        return fail("invalid_input", "evaluate request must be a plain object");
      }
      const { facts = {}, date, overrides = null } = request;
      if (facts !== null && facts !== undefined && !isPlainObject(facts)) {
        return fail(
          "invalid_input",
          "evaluate requires facts to be a plain object or null; use evaluateRaw for raw JSON text",
        );
      }
      if (overrides !== null && overrides !== undefined && !isPlainObject(overrides)) {
        return fail(
          "invalid_input",
          "evaluate requires overrides to be a plain object or null; use evaluateRaw for raw JSON text",
        );
      }
      let factsJson;
      let overridesJson;
      try {
        factsJson = facts === null || facts === undefined ? "{}" : JSON.stringify(facts);
        overridesJson =
          overrides === null || overrides === undefined ? null : JSON.stringify(overrides);
      } catch (err) {
        return fail("invalid_input", `failed to serialize request objects: ${err}`);
      }
      const raw = evalEnvelope(factsJson, date, overridesJson);
      if (!raw.ok) return raw;
      try {
        return { ok: true, result: JSON.parse(raw.json) };
      } catch (err) {
        return fail("evaluation", `failed to parse engine JSON result: ${err}`);
      }
    },
    evaluateRaw(request) {
      if (!isPlainObject(request)) {
        return fail("invalid_input", "evaluateRaw request must be a plain object");
      }
      const { factsJson, date, overridesJson = null } = request;
      if (typeof factsJson !== "string") {
        return fail("invalid_input", "evaluateRaw requires factsJson to be a string");
      }
      if (overridesJson !== null && overridesJson !== undefined && typeof overridesJson !== "string") {
        return fail("invalid_input", "evaluateRaw requires overridesJson to be a string or null");
      }
      return evalEnvelope(factsJson, date, overridesJson ?? null);
    },
    dispose() {
      if (disposed || poisoned) return;
      disposed = true;
      try {
        exports.free_engine(handle);
      } catch {
        poisoned = true;
      }
    },
  };

  return { ok: true, engine };
}

export async function loadEngine(wasmBytes, bundleBytes) {
  const outcome = await tryLoadEngine(wasmBytes, bundleBytes);
  if (!outcome.ok) throw new EngineLoadError(outcome.error);
  return outcome.engine;
}

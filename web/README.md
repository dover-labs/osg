# Browser Packaging (`web/`)

This folder holds the ES module wrapper (`src/index.js`), TypeScript declarations (`src/index.d.ts`), and verification tests for running `osg-engine` in a browser or Node via WebAssembly (`engine-wasm/`).

Build outputs write to `web/dist/` (gitignored):

- `osg_engine.wasm`
- `index.js`
- `index.d.ts`
- `utopia.bundle.json`

## Bundle Format (`bundle_format_version: "0.1"`)

`scripts/build_bundle.py` packs one slice and its jurisdiction file into a deterministic JSON bundle.

Top-level JSON object:

```json
{
  "bundle_format_version": "0.1",
  "sha256": "<64-char lowercase hex>",
  "files": {
    "jurisdiction_json": "<LF-normalized UTF-8 text>",
    "rule_json": "<LF-normalized UTF-8 text>",
    "constants_jsonl": "<LF-normalized UTF-8 text>",
    "forks_jsonl": "<LF-normalized UTF-8 text>",
    "evidence_jsonl": "<LF-normalized UTF-8 text>",
    "provisions_jsonl": "<LF-normalized UTF-8 text>",
    "versions": [
      { "name": "<filename.json>", "content": "<LF-normalized UTF-8 text>" }
    ]
  }
}
```

### Canonical SHA-256 Byte Sequence

Normalize all file texts to `\n` line endings before hashing and serialization.
Sort `versions` entries in ascending lexicographical order by `name`.
Compute lowercase hex SHA-256 over the exact byte sequence:

```text
utf8("jurisdiction.json") || 0x00 || utf8(jurisdiction_json) || 0x00 ||
utf8("rule.json")         || 0x00 || utf8(rule_json)         || 0x00 ||
utf8("constants.jsonl")   || 0x00 || utf8(constants_jsonl)   || 0x00 ||
utf8("forks.jsonl")       || 0x00 || utf8(forks_jsonl)       || 0x00 ||
utf8("evidence.jsonl")    || 0x00 || utf8(evidence_jsonl)    || 0x00 ||
utf8("provisions.jsonl")  || 0x00 || utf8(provisions_jsonl)  || 0x00 ||
for each entry in versions (sorted ascending by name):
  utf8("versions/") || utf8(entry.name) || 0x00 || utf8(entry.content) || 0x00
```

`load_engine` recomputes this digest inside WebAssembly and rejects hash mismatches (`bundle_hash_mismatch`), malformed JSON (`invalid_bundle`), and unknown format versions (`unsupported_bundle_version`).

## Wasm Buffer Ownership and Trap Behavior

- **Input buffer (`INPUT_BUF`):** Owned and reused by the Wasm module. Call `alloc_input(len)` to reserve input bytes, copy UTF-8 bytes into `[ptr..ptr+len]`, and call `load_engine` or `evaluate`.
- **Output buffer (`OUTPUT_BUF`):** Owned and reused by the Wasm module. `load_engine` and `evaluate` write `[status_byte, payload_bytes...]` and return the buffer pointer. Call `last_output_len()` and copy output before the next Wasm call.
- **Errors and panics:** Engine errors, bundle errors, unknown handles, invalid UTF-8, and malformed requests return status byte `0x01` with JSON error data without trapping. A Rust panic raises `WebAssembly.RuntimeError`, which the JS loader catches and maps to `{ ok: false, error: { kind: "wasm_trap", message } }`.

## Commands

```bash
python -B scripts/build_web.py
node web/tests/artifact_scan.mjs
node web/tests/imports.mjs
node web/tests/parity.mjs
```

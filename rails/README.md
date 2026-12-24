# OSG Opt-In Unison Rails

Optional, zero-dependency infrastructure adapters for Open Source Government (OSG). Core Rust engines, zero-import WebAssembly builds (`osg_engine.wasm`, `osg_decisions_wasm`), and schemas do not depend on anything in this directory.

Unlike the browser sandbox (which sends nothing), calls to a running HTTP API or remote MCP endpoint are transmitted by the caller to that server. Local `--offline` stdio MCP and CLI execution remain air-gapped.

## Categories

- `agentic/`: `dover.rail/1` capability descriptor (`manifest.json`), Reference MCP server (`mcp-server.mjs`), and JSON CLI (`cli.mjs`).
- `api/`: Stateless loopback Reference HTTP/JSON API server (`http-server.mjs`) and OpenAPI 3.1.0 spec (`openapi.json`).
- `chain/`: Neutral artifact anchor adapters (`INTERFACE.md`, `registry.mjs`) for `.osg.json` bundles, AI model manifests, and rift alerts.
- `storage/`: Content-addressed blob storage adapters (`INTERFACE.md`, `registry.mjs`) for open model weights, portal feeds, and exchange bundles.
- `attestation/`: Hardware, TEE, and compute provenance profile router (`INTERFACE.md`, `registry.mjs`).
- `metering/`: Strictly opt-in operator HTTP 402 adapters (`INTERFACE.md`, `registry.mjs`).

## Verification

```bash
node --test rails/tests/rails.test.mjs
```

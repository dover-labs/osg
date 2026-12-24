# Open Source Government (OSG)

OSG defines an open standard and deterministic verification stack across four public modules, integrating Dover Labs sibling protocols (`envelope`, `envelope-jev`, `rito`, `rulediff`, and `cem-core`) in unison:

- **Module 01 (Regulation):** Normative rules, L0-L5 Support Ladder, checked `i128` evaluation (`osg-engine`), and zero-import WebAssembly (`osg_engine.wasm`).
- **Module 02 (Decisions):** Automatic judgment gate, `rito` bounded dispute windows (`E0`-`E4`) and diversity draws (`VSet`), commit-reveal sealed panels, separation of powers, objective `osg.fault-proof/1` with honest-minority shield, and multi-level court charters (`osg-decisions`).
- **Module 03 (Data Stream Portals):** Thin authenticated fact streams over `envelope` with publisher thresholds, staleness bounds, revocation, supersession, and conflict checks (`osg-portals`).
- **Module 04 (Verification and Assurance):** All-the-way-down attestation (`aws-nitro/1`, `hardwired-asic/1`), `envelope` RFC 6962 witnessed logs, AI model weight manifests (`osg.model-manifest/1`), inference proofs (`osg.inference-proof/1`), and `cem-core` HardwareAttested GPU-Seconds (`osg-assurance`).
- **Governance Fabric (`osg-governance`):** Anti-drift `rp::interp` floor monotonicity, golden benchmark gates, integer basis-point anti-rift alerts (`osg.rift-alert/1`), anonymized post-normative law vectors (`osg.law-vector/1`, `osg.postnorm-policy/1`), and counterfactual RuleDiff amendment simulation.

## Layout

| Path | Contents |
| :--- | :--- |
| `spec/LADDER.md` | Module 01 support ladder specification (L0 to L5) |
| `spec/RULE_FORMAT.md` | Module 01 declarative rule format v0.1 (24 closed operators) |
| `spec/DECISIONS.md` | Module 02 automatic judgment, commit-reveal panels, courts, and fault proofs |
| `spec/PORTALS.md` | Module 03 data stream portals and signed fact verification |
| `spec/ASSURANCE.md` | Module 04 attestation, AI weight manifests, CEM proofs, and tech notarization |
| `spec/GOVERNANCE.md` | Anti-drift, anti-rift, post-normative law vectors, and counterfactual replay |
| `spec/schema/*.schema.json` | 28 closed JSON Schema 2020-12 files (`https://doverlabs.xyz/schema/osg/<name>.schema.json`) |
| `engine/` | Module 01 Rust rule engine (`osg_engine`), CLI (`osg-engine`), and Utopia fixture |
| `engine-wasm/` | Module 01 zero-import WebAssembly C-ABI (`osg_engine_wasm`) |
| `modules/assurance/` | Module 04 adapter over `envelope`, `envelope-jev`, and `cem-core` (`osg-assurance`) |
| `modules/portals/` | Module 03 data stream portals crate (`osg-portals`) |
| `modules/governance/` | Anti-drift, anti-rift, post-normative vectors, and RuleDiff simulator (`osg-governance`) |
| `modules/decisions/` | Module 02 decisions engine, `rito` diversity/windows, CLI (`osg-decisions`), and Utopia E2E vectors |
| `modules/decisions-wasm/` | Zero-import WebAssembly C-ABI covering 8 unison verification endpoints (`osg_decisions_wasm`) |
| `scripts/` | Deterministic bundle builder, WebAssembly build script, and 28-schema validator |
| `web/` | Browser and Node ES module wrappers, TypeScript declarations, and parity tests |
| `tests/` | Python schema validation and bundle determinism test suite |

## Verification

Run these commands from the repository root:

```bash
python -B scripts/validate_schemas.py
python -B -m pytest -q
cargo clippy --manifest-path engine/Cargo.toml --all-targets --locked -- -D warnings
cargo test --manifest-path engine/Cargo.toml --locked
cargo clippy --manifest-path engine-wasm/Cargo.toml --all-targets --locked -- -D warnings
cargo test --manifest-path engine-wasm/Cargo.toml --locked
cargo clippy --manifest-path modules/Cargo.toml --workspace --all-targets -- -D warnings
cargo test --manifest-path modules/Cargo.toml --workspace --release
python -B scripts/build_web.py
node web/tests/artifact_scan.mjs
node web/tests/imports.mjs
node web/tests/parity.mjs
node web/tests/decisions_parity.mjs
node modules/decisions-wasm/tests/wasm_runtime.mjs
```

## Provenance

- Portal: `https://doverlabs.xyz/osg/`
- Contact: `hi@doverlabs.xyz`
- OpenPGP fingerprint: `0F7F B9F3 447A A7D4 BEAB C4CA 3FCE BADC 1A41 466A`

## Optional Rails

Opt-in agentic (Reference MCP server and JSON CLI), stateless Reference HTTP API, chain-anchor, content-addressed storage, attestation, and metering adapters live under [`rails/`](rails/README.md). Core Rust engines and zero-import WebAssembly builds remain offline and zero-dependency.

## License

Apache-2.0. See `LICENSE` and `NOTICE`.

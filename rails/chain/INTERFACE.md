# OSG Unison Chain Rail (`chain/`)

Status: Draft v1.0 · License: Apache-2.0

Neutral chain binding for anchoring `.osg.json` jurisdiction bundles, `osg.model-manifest/1` open AI model weight roots, and `osg.rift-alert/1` governance checkpoints.

- `evm/`: `OsgGovernanceAnchor.sol` (`^0.8.24`), ABI JSON, unsigned calldata builder, and receipt verifier.
- `sui/`: Move 2024 `osg_anchor::anchor`, unsigned PTB call intent builder, and receipt verifier.

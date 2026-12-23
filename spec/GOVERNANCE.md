# OSG Governance Fabric: Model Weights, Anti-Corruption, Anti-Rift, and Post-Normative Law Vectors (v0.1)

Status: v0.1. Keywords `MUST`, `MUST NOT`, `SHOULD`, and `MAY` follow RFC 2119.

OSG does not rebuild sibling Dover Labs protocols. It integrates `envelope` (`envelope` and `envelope-jev`), `rito`, `rulediff` (`rp`), and `cem` (`cem-core`) directly as workspace dependencies and adds the governance fabric required for accountable state decisions.

## 1. Sibling Rail Integration

| Rail | Direct Role in OSG |
| :--- | :--- |
| `envelope` + `envelope-jev` | Strict canonical JSON, domain-separated SHA-256 digests, strict Ed25519, RFC 6962 witnessed transparency logs, Trust Ladder 0-4, `aws-nitro/1`, and `hardwired-asic/1` silicon attestations. |
| `rito` | Execution classes `E0`-`E4`, validator-set diversity caps (`max_share_per_group_bp`, `min_groups`, `min_vendors`, `min_sites`), beacon-seeded committee draws, recusal replacement, bounded challenge windows, and currency-agnostic bond/forfeit mechanics. |
| `rulediff` (`rp`) | Signed native legislative acts (`rp.act/1`), drafting checks, and floor-preserving interpretation layers (`rp.interp-layer/1`, `rp.interp-diff/1`) that cannot relax immutable `base_floor` thresholds and fail closed on expiry. |
| `cem` (`cem-core`) | Deterministic GPU compute metering (`cem-eval/1`, `cem-unit/1`, `HardwareAttested` Matched GPU-Seconds) proving AI inference ran on contracted hardware. |

## 2. AI Model Weight Manifests and Proof Hashes (`osg.model-manifest/1`, `osg.inference-proof/1`)

- Every AI model admitted to a charter panel MUST publish a signed `osg.model-manifest/1`.
- `weights_merkle_root` MUST equal the counted `envelope::merkle::counted_root` over `shard_digests` in order.
- Each manifest MUST carry at least one content-addressed storage locator (`ipfs`, `arweave`, `filecoin`, or `https-sha256`) and at least one chain-agnostic anchor receipt verifying inclusion of `manifest_id` under `anchored_root`.
- Each `osg.inference-proof/1` binds `model_manifest_id`, `weights_merkle_root`, `input_digest`, and `output_digest` to:
  1. a verified `envelope` or `envelope-jev` hardware attestation (`aws-nitro/1` or `hardwired-asic/1`) whose measurement is in `manifest.allowed_measurements`;
  2. at least one verified log or chain anchor; and
  3. optional `cem-core` `cem_unit` evidence (`status == "matched"`, `matched_gpu_seconds > 0`, and `hardware-attested` in `source_classes` when `require_cem_hardware_attested == true`). `unobserved` never passes.

## 3. Anti-Corruption, Separation of Powers, and Incentives (`osg.panel-commit/1`, `osg.fault-proof/1`)

- **Commit-Reveal Panels:** When `commit_reveal_required == true`, drawn operators MUST submit `osg.panel-commit/1` strictly before `commit_by = level_start + commit_within_seconds`, where `commit_digest = digest("osg", 1, "panel-commit", { case_id, level, operator_id, salt, runs })`. Operators reveal `osg.panel-run/1` only after `commit_by` (or after all drawn operators commit) and strictly before `run_by`.
- **Separation of Powers:** When `separation_policy.enforce_disjoint_roles == true`, no Ed25519 key MAY hold more than one role across rule authors, portal publishers, model operators, authorities, cosigners, and transparency-log witnesses.
- **Diversity Caps:** Operator selection delegates directly to `rito::modules::VSet` (`max_share_per_group_bp`, `min_groups`, `min_vendors`, `min_sites`). Charter panels additionally enforce `min_model_families` and `max_share_per_model_family_bp`.
- **Objective Fault Proofs and Honest-Minority Shield:** The engine emits currency-agnostic `osg.fault-proof/1` records ONLY for verifiable cryptographic or procedural faults (`equivocation`, `non_reveal`, `liveness_omission`, `weight_mismatch`, `portal_contradiction`, `frivolous_challenge`), compatible with `rito` bond forfeiture and challenger reward claims. Operators in the minority on a genuine `split` or `outside_tolerance` case, or overridden by a court deviation, MUST NOT be slashed when their anchored weights, attestations, and commit-reveal procedure verify (`honest_minority_shielded == true`).

## 4. Anti-Drift and Anti-Rift (`osg.rift-alert/1`)

- **Anti-Drift:** Operational gate overlays MUST pass `rp::interp::InterpState` (`respects_floor == true` and unexpired). Before promoting a new model manifest or rule revision, pinned golden benchmark cases replay deterministically; if `golden_flip_rate_bp` exceeds policy tolerance or a floor weakens, `drift_blocked = true` fails closed.
- **Anti-Rift:** Every epoch computes deterministic integer basis-point indicators (`0..=10000`, zero floats): `open_fork_persistence_bp`, `max_open_fork_age_seconds`, `panel_dispersion_bp`, `authority_deviation_bp`, `portal_schism_bp`, and `ghost_rate_bp`. Any breach emits an `osg.rift-alert/1` triggering bounded `rito` reconciliation or an `rp` legislative amendment.

## 5. Post-Normative Rules and Law Vectors (`osg.law-vector/1`, `osg.postnorm-policy/1`)

- Every epoch aggregates anonymized, zero-PII integer outcome and friction vectors (`osg.law-vector/1`) per `(jurisdiction_id, rule_id, provision_address, fork_id, epoch_id)` across ten dimensions (`ghost_l0_bp`, `open_fork_bp`, `panel_dispersion_bp`, `challenge_rate_bp`, `challenge_upheld_bp`, `court_deviation_bp`, `appeal_reversal_bp`, `portal_conflict_bp`, `silence_rate_bp`, `median_resolution_seconds`), plus composite `friction_bp` and epoch-over-epoch integer L1 distance `drift_l1_bp`.
- Declarative `osg.postnorm-policy/1` rules emit mandatory review, fork-clarification, or sunset triggers only after `sample_size >= min_sample_size` across `consecutive_epochs`.
- Before enacting an `rp.act/1` amendment, the counterfactual simulator replays anonymized historical case snapshots through `osg-engine` and `rp` to report predicted `ghost_delta_bp`, `open_fork_delta_bp`, `flipped_cases`, and `floor_preserved`.

## 6. Schemas

- `https://doverlabs.xyz/schema/osg/model_manifest.schema.json` (`osg.model-manifest/1`)
- `https://doverlabs.xyz/schema/osg/inference_proof.schema.json` (`osg.inference-proof/1`)
- `https://doverlabs.xyz/schema/osg/panel_commit.schema.json` (`osg.panel-commit/1`)
- `https://doverlabs.xyz/schema/osg/fault_proof.schema.json` (`osg.fault-proof/1`)
- `https://doverlabs.xyz/schema/osg/rift_alert.schema.json` (`osg.rift-alert/1`)
- `https://doverlabs.xyz/schema/osg/law_vector.schema.json` (`osg.law-vector/1`)
- `https://doverlabs.xyz/schema/osg/postnorm_policy.schema.json` (`osg.postnorm-policy/1`)

# OSG Module 02: Decisions, Automatic Judgment, and Courts (v0.1)

Status: v0.1. Keywords `MUST`, `MUST NOT`, `SHOULD`, and `MAY` follow RFC 2119.

Module 02 executes deterministic decisions over Module 01 rules, Module 03 portals, Module 04 assurance, and the OSG Governance Fabric (`spec/GOVERNANCE.md`). It imports `envelope`, `envelope-jev`, `rito`, `rp` (RuleDiff), and `cem-core` directly to enforce automatic judgment, Rito bounded dispute windows (`E0` to `E4`) and `VSet` diversity caps, commit-reveal anti-corruption panels, separation of powers, currency-agnostic fault proofs with an honest-minority shield, visible deviations, anti-drift/anti-rift monitoring, post-normative law vectors, and Module 01 court orders.

## 1. Scope and Proof Boundary

A **charter** (`osg.charter/1`) pins one Module 01 bundle (`bundle_sha256`), one engine binary (`engine_wasm_sha256`), required Module 03 portals, one Module 04 policy, one automatic-judgment gate, and an ordered hierarchy of authority levels.

Every decision report emits these three mandatory limitations verbatim after Module 04's four limitations:

1. `Automatic judgment proves that a pinned rule ran deterministically over portal-verified facts under a pinned assurance policy. It does not prove facts outside the portal stream.`
2. `An aggregate of attested panel runs is a reference, not the law. A court or authority may depart from it, and every departure stays visible.`
3. `Finality means the dispute or appeal window closed under the charter rules. It is not a finding that the outcome is just.`

## 2. Automatic Judgment Gate

Automatic judgment runs Module 01 `osg-engine` over the pinned bundle and Module 03 verified facts at `(as_of_date, evaluated_at)`.

The gate returns `mode: "automatic"` only when all seven conditions hold:

1. `charter.auto_judgment.enabled == true` and charter structure validates.
2. Bundle canonical SHA-256, `rule.json` ID, `jurisdiction.json` ID, and `engine_wasm_sha256` match the charter pins.
3. Every field in `charter.required_portals` passes Module 03 and Module 04 verification.
4. `osg-engine` returns `ghost == false` and a non-null `working_answer` with a valid `outcome_field` in `charter.outcomes`.
5. Every `active_fork` satisfies `support_level >= charter.auto_judgment.min_support_level`.
6. When `block_on_contested == true`, no `active_fork` has `state == "contested"`.
7. No active `court_flag` covering `as_of_date` has an `effect` listed in `charter.auto_judgment.block_on_court_flag`.

When condition 4, 5, 6, or 7 fails, the gate MUST return `mode: "escalated"` targeting `charter.auto_judgment.escalation_level` with explicit reasons (`ghost_unsupported`, `insufficient_support_level`, `contested_fork`, `blocking_court_flag`).

When condition 1, 2, or 3 fails, evaluation fails closed with an error.

## 3. Bounded Dispute Window (Rito Alignment)

Each automatic judgment declares a Rito execution class (`E0`, `E1`, `E2`, `E3`, or `E4`) and `dispute_window_seconds` (`>= 1` for `E2`, `E3`, `E4`; `>= 0` for `E0`, `E1`).

- Opening a case with a passing automatic judgment enters `stage: "dispute_window"` with `dispute_by = opened_at + dispute_window_seconds`.
- With no valid `osg.challenge/1` before `dispute_by`, the case reaches `stage: "final"` (`finality_mode: "automatic"`) at `dispute_by`.
- A valid `osg.challenge/1` entered strictly before `dispute_by` suspends automatic finality and starts `charter.auto_judgment.escalation_level`.
- Multi-signature authorities (`threshold > 1`) MUST NOT file single-signature challenges.

## 4. Multi-Level Courts, Silence, Beacon Panels, and Deviations

Each level `1..=N` in `charter.levels` defines a distinct `authority_id`, `role` (`agency | tribunal | court | supreme_court`), `decide_within_seconds`, `on_silence` (`escalate | upheld | { outcome }`), `appeal_within_seconds` (required for `1..N-1`, omitted for `N`), `can_emit_court_flag`, `can_close_fork`, and optional `judgment_panel`:

- **Silence:** If no decision arrives before `decide_by = level_start + decide_within_seconds`, `on_silence` fires at `decide_by`. `escalate` starts `level + 1` (forbidden at level `N`). `upheld` repeats the prior outcome (forbidden at level `1`). `{ outcome }` deems the level decided with `outcome`.
- **Beacon panel draw:** Beacon rounds MUST strictly increase. Take the first `osg.beacon/1` published strictly after `level_start`. Sort operators ascending by `SHA-256(beacon_value || 0x00 || case_id || 0x00 || decimal(level) || 0x00 || operator_id)` and draw `panel_size`.
- **Attested panel runs:** Each drawn operator submits at most one `osg.panel-run/1` strictly before `run_by = level_start + run_within_seconds` covering every pinned model in `judgment_panel.models`. When `require_run_attestation == true`, the run MUST pass Module 04 verification against `charter.assurance_policy_digest` at ledger entry.
- **Panel state:** State is `complete` once all drawn operators run (or `t >= run_by` with `>= quorum` runs), `failed` at `t >= run_by` with `< quorum`, and `open` otherwise. Authorities MUST NOT decide while state is `open`.
- **Aggregation:** `majority` requires strict `> 50%` (else `split`). `unanimous` requires identical runs (else `split`). `median` computes the lower median over exact `i128` scaled decimals and marks runs outside `tolerance_bp` when `|outcome - median| * 10000 > tolerance_bp * median`.
- **Visible deviations:** Numeric comparisons use exact `i128` equality. When an aggregate exists and an authority departs from it (or from `split`), `deviation.reasons` MUST be non-empty. Matching decisions MUST omit `deviation`. Silent departures record `{ level, by: "silence", aggregate, outcome }`.
- **Party rekey and appeals:** Unconfirmed party rekeys activate after `rekey_delay_seconds` and never revert prior active keys. Only the active party key MAY submit `osg.appeal/1` strictly before `appeal_by = decided_at + appeal_within_seconds`.

## 5. Court-to-Regulation Feedback (`osg.court-order/1`)

An authority with `can_emit_court_flag` or `can_close_fork` MAY emit a notarized `osg.court-order/1` after deciding a case at that level:

- **`court_flag`:** Emits a validated Module 01 `court_flag.schema.json` record (`pending`, `suspension`, `upheld`, `struck_down`, `modified`) with valid ISO interval dates and `case == case_id`. It blocks future automatic judgments when its `effect` matches `block_on_court_flag`.
- **`closure`:** Emits a validated Module 01 `closure.schema.json` record (`resolve` or `prune`, `scope: "everyone" | "one party" | "one_party"`). `resolve` MUST specify `target_branch`. Only a `scope: "everyone"` closure issued by an authority listed in Module 01 `jurisdiction.json` closes a fork to L5 globally.

## 6. Schemas

- `https://doverlabs.xyz/schema/osg/charter.schema.json` (`osg.charter/1`)
- `https://doverlabs.xyz/schema/osg/decision_case.schema.json` (`osg.case/1`)
- `https://doverlabs.xyz/schema/osg/panel_run.schema.json` (`osg.panel-run/1`)
- `https://doverlabs.xyz/schema/osg/decision.schema.json` (`osg.decision/1`)
- `https://doverlabs.xyz/schema/osg/appeal.schema.json` (`osg.appeal/1`)
- `https://doverlabs.xyz/schema/osg/court_order.schema.json` (`osg.court-order/1`)

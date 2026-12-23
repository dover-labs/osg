# OSG Module 03: Data Stream Portals (v0.1)

Status: v0.1. Keywords `MUST`, `MUST NOT`, `SHOULD`, and `MAY` follow RFC 2119.

Module 03 specifies authenticated fact streams for OSG Module 01 rules and Module 02 decisions. Decisions MUST reject unsigned caller inputs when a charter binds a field to a portal.

## 1. Scope and Proof Boundary

A **portal** (`osg.portal/1`) declares one fact stream, allowed input fields, publisher key thresholds, a staleness limit (`max_staleness_seconds`), and one pinned Module 04 policy (`policy_digest`).

A **portal fact** (`osg.fact/1`) binds one subject, one field, one strict JSON value, one observation time, one effective date range, and one Module 04 notarization.

This module verifies publisher attribution, field scope, freshness, non-revocation, non-conflict, and Module 04 policy compliance. It does not prove physical facts outside the signed stream.

## 2. Portal Declaration (`osg.portal/1`)

- `schema`: `"osg.portal/1"`
- `portal_id`: `[a-z0-9][a-z0-9_.-]{0,63}`
- `jurisdiction_id`: Module 01 jurisdiction ID
- `stream_kind`: `"official_gazette" | "registry" | "court_docket" | "regulator_feed" | "telemetry"`
- `publishers`: non-empty list of `{ id, keys, threshold }` with distinct IDs, unique canonical Ed25519 keys, and `1 <= threshold <= len(keys)`
- `fact_keys`: non-empty list of distinct allowed input field names
- `max_staleness_seconds`: integer `>= 1`
- `policy_digest`: `"sha256:..."` digest of the pinned `osg.assurance-policy/1`

## 3. Portal Facts (`osg.fact/1`) and Revocations (`osg.fact-revocation/1`)

Each `osg.fact/1` record contains:

- `fact_id`: `digest("osg", 1, "fact", record without fact_id, sig_set, and notarization)`
- `portal_id`: registered portal ID
- `subject_id`: opaque subject identifier (`[a-zA-Z0-9._:-]{1,128}`)
- `field`: MUST appear in `portal.fact_keys`
- `value`: strict JSON value (floats forbidden)
- `observed_at`: UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`)
- `valid_from`: ISO calendar date (`YYYY-MM-DD`)
- `valid_until`: ISO calendar date (`YYYY-MM-DD`, `>= valid_from`) or `null`
- `supersedes`: prior `fact_id` or `null`
- `publisher_id`: listed publisher ID in `portal.publishers`
- `sig_set`: strict Ed25519 signatures from distinct keys of `publisher_id` meeting `publisher.threshold`
- `notarization`: `osg.notarization/1` with `subject_id == fact_id` and `subject_kind == "fact"`

Each `osg.fact-revocation/1` record contains `portal_id`, `publisher_id`, `fact_id`, `revoked_at`, `reason`, and `sig_set` meeting `publisher.threshold`. Revocations apply strictly within `(portal_id, fact_id)`.

## 4. Verification Rules at `(as_of_date, at_ts)`

Verify inputs for `(subject_id, as_of_date, at_ts)` against `required_portals` (`field -> portal_id`) in this order:

1. **Portal binding:** Require every field from its bound `portal_id` and verify `field` is in `portal.fact_keys`.
2. **Integrity and signatures:** Recompute `fact_id`, check `publisher_id` membership, validate strict JSON `value`, and verify `sig_set` up to `publisher.threshold`.
3. **Module 04 assurance:** Verify `fact.notarization` against the portal's `policy_digest`. Reject any fact that fails policy.
4. **Revocation:** Exclude any fact matched by a valid revocation for the same `(portal_id, fact_id)` with `revoked_at <= at_ts`.
5. **Freshness and effective window:** Exclude facts with `observed_at > at_ts`, `at_ts - observed_at > max_staleness_seconds`, `as_of_date < valid_from`, or `as_of_date > valid_until`. Reject any fact with `valid_until < valid_from`.
6. **Supersession:** Reject self-supersession, cross-portal or cross-field supersession, backward-time supersession (`superseder.observed_at < target.observed_at`), and supersession cycles. Exclude valid superseded targets.
7. **Deterministic selection and conflicts:** Deduplicate by `fact_id` and sort active facts by `(observed_at DESC, fact_id ASC)`. If two active facts disagree on `value`, fail closed with `conflicting_facts`.
8. **Completeness:** If a required field has no active fact, fail closed with deterministic error priority (`assurance_failed` > `revoked_fact` > `stale_fact` > `missing_fact`).

Verified assembly emits:

- deterministic `facts` map passed to `osg-engine`;
- `facts_digest = digest("osg", 1, "facts-snapshot", { subject_id, as_of_date, at_ts, facts, fact_ids })`;
- per-field provenance (`fact_id`, `portal_id`, `publisher_id`, `observed_at`, `trust_level`, `policy_digest`, `accepted_measurements`).

## 5. Schemas

- `https://doverlabs.xyz/schema/osg/portal.schema.json` (`osg.portal/1`)
- `https://doverlabs.xyz/schema/osg/portal_fact.schema.json` (`osg.fact/1`)

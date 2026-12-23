# Rule Format Specification

Format version: `0.1`

This document defines the declarative rule format executed by the rule engine. A rule file is a JSON document validated by `spec/schema/rule.schema.json`. It separates legal formulas from engine code so one engine evaluates any jurisdiction and any slice without jurisdiction-specific logic in compiled code.

## 1. Design Constraints

1. **Exact arithmetic only.** All integers use checked 128-bit signed integers (`i128`). Monetary or quantity amounts use integer minor units at fixed scale 2 (two decimal places) paired with an explicit unit string from the data. Ratios use reduced exact integer fractions (`numerator / denominator` with `denominator > 0`). Floating-point arithmetic is prohibited in both data ingestion and evaluation.
2. **Strict data ingestion.** Any non-integer JSON number token in a rule file, constant file, fork file, or input file is an error. Amounts and ratios must be represented as decimal strings or exact integers in data files.
3. **No legal numbers as literals.** Monetary amounts, ratios, and calendar dates must not appear as expression literals. They enter a rule only through `const` (referencing `constants.jsonl`), `effect_start` (reading `versions/*.json`), `eval_date`, or declared caller inputs. The `literal` operator accepts only integer `0`, integer `1`, booleans (`true`, `false`), `null`, and identifier keys (strings or string lists that are neither numbers nor ISO dates).
4. **No silent rounding.** Multiplying an amount by a ratio must be exact (`(minor_units * numerator) % denominator == 0`). Any non-exact product is an evaluation error unless the `multiply` node explicitly carries a `rounding` object naming both the rounding `mode` and the provision `address` that authorizes it.
5. **Unit safety.** Every amount carries its `unit` string from `constants.jsonl`. Adding, subtracting, taking minimum/maximum, or comparing amounts of different units is an error. Unitless integer `0` acts as the additive zero for any amount unit; non-zero integers never coerce to amounts.
6. **Acyclic bindings.** Top-level `bindings` are an ordered array of `{ "name", "expr" }` entries. Binding `i` may reference (`ref`) only bindings at index `< i`. Forward references, self-references, duplicate binding names, and cycles are rejected at load time.
7. **Every step cites law.** Every expression node carries a non-empty `addresses` array of provision addresses. Every active constant, fork branch, and expression step is recorded in the evaluation trace.
8. **Closed schema.** Both `rule.json` and this specification carry `"format_version": "0.1"`. Unknown operators and unknown keys are rejected by `spec/schema/rule.schema.json` and by the engine loader.

## 2. Top-Level Structure

A rule document is a JSON object with these fields (`additionalProperties: false`):

| Field | Required | Description |
|---|---|---|
| `format_version` | Yes | Must be `"0.1"`. |
| `id` | Yes | Unique rule identifier string. |
| `description` | Yes | Short description of the obligation modeled by the rule. |
| `subjects` | Yes | Subject resolution table (see Section 3). |
| `inputs` | Yes | Ordered array of declared caller inputs (see Section 4). |
| `forks` | Yes | Ordered array of `{ "fork_id", "when" }` entries activating forks in `forks.jsonl`. |
| `unmodeled` | No | Optional pre-scope or out-of-scope guard `{ "when", "regime", "step", "addresses" }`. |
| `bindings` | Yes | Ordered array of `{ "name", "expr" }` acyclic intermediate definitions (lazily evaluated and memoized). |
| `regime` | Yes | Expression returning the active regime identifier key (`string`). |
| `unresolved_regime` | No | Optional expression returning the regime key when an active level 0 fork prevents evaluating the main body. |
| `outputs` | Yes | `{ "primary": [...], "extra": [...] }` output definitions (see Section 5). |

## 3. Subject Resolution

The `subjects` object declares subject resolution as data without hard-coding subject identifiers in the engine:

- `input_field`: name of the nullable string input carrying the caller's subject id.
- `allowed`: non-empty list of valid subject ids.
- `default`: default subject id used when the caller omits `input_field` and no `inferred` rule matches.
- `inferred`: ordered array of `{ "when_input_true", "subject", "assume_flag" }`. When the caller omits `input_field` and the named boolean input is `true`, the engine selects `subject` and sets `subject_assumed = assume_flag`. When the caller omits `input_field` and no `inferred` rule matches, the engine selects `default` and sets `subject_assumed = true`. When the caller supplies `input_field`, `subject_assumed = false`.
- `sync_true_for_subject`: optional array of `{ "subject", "input_field" }`. When the resolved subject equals `subject`, the engine sets `input_field = true`. When the caller supplies a different subject while `input_field` is `true`, the engine rejects the input as conflicting.

## 4. Inputs

Each entry in `inputs` declares one caller input field:

- `name`: field identifier.
- `type`: one of `"string"`, `"bool"`, `"date"`, `"string_list"`, `"int"`.
- `nullable`: optional boolean (default `false`).
- `allowed`: optional array of allowed string values (for `"string"` and `"string_list"`).
- `default`: default value when omitted (`null`, boolean, string key, string list, or `0`/`1`).
- `addresses`: non-empty array of provision addresses recorded in `trace.inputs`.

Unknown caller input fields and values outside `allowed` are rejected. List inputs are deduplicated and sorted lexicographically on normalization.

## 5. Outputs

The `outputs` object has:

- `primary`: non-empty ordered array of `{ "name", "type", "unit"?, "expr" }`. Evaluates to the fields of `computed`, `working_answer` (when `ghost` is `false`), and each entry in `branch_evaluations`. Supported types are `"amount"`, `"int"`, `"bool"`, `"string"`. When `type` is `"amount"` and `unit` is set, the engine verifies the evaluated amount's unit matches `unit` (or accepts unitless `0` formatted as `"0.00"`).
- `extra`: optional ordered array of `{ "name", "type", "unit"?, "expr", "unresolved_expr"?, "unmodeled_value" }`. Populates additional top-level scalar fields in the evaluation result.

## 6. Value Types

Every expression evaluates to one of eight runtime value types:

- `int`: exact signed `i128`.
- `amount`: `{ minor: i128, unit: String }` at scale 2 (`1.00` = `100` minor units).
- `ratio`: `{ num: i128, den: i128 }` with `den > 0`, reduced by `gcd`.
- `date`: proleptic Gregorian calendar date (`YYYY-MM-DD`).
- `bool`: `true` or `false`.
- `string`: UTF-8 string key.
- `string_list`: sorted deduplicated list of UTF-8 strings.
- `null`: absence of value.

## 7. Closed Operator List (24 Operators)

Every expression node is a JSON object with required `"op"` and required non-empty `"addresses"` (`array<string>`), plus optional `"step"` (`string` label for trace readability).

### 7.1 Leaves and References (7)

1. **`literal`**
   - Fields: `value` (required).
   - Allowed `value` forms: integer `0`, integer `1`, `true`, `false`, `null`, an identifier string matching `^[A-Za-z][A-Za-z0-9_-]*$`, or an array of such identifier strings.
   - Numeric literals other than `0` and `1`, ISO date strings, and decimal numeric strings are rejected.

2. **`input`**
   - Fields: `name` (required, string matching a declared input).
   - Returns the normalized value of the named caller input.

3. **`const`**
   - Fields: `name` (required, string matching a record in `constants.jsonl`).
   - Returns the typed constant value (from `constants.jsonl` or `overrides.constants`) and records `{ name, value, unit, address, overridden }` in `trace.constants`.
   - Constants whose `unit` is `"date"` are parsed as `date`; `"ratio"` as reduced `ratio`; `"int"` as `int`; all other units (currency or quantity units) as `amount` carrying `unit`.
   - Date constants whose date is already carried by a version diff in `versions/` must not be referenced by `const`; rules must use `effect_start` or `in_effect` instead.

4. **`ref`**
   - Fields: `name` (required, string matching an earlier binding in `bindings`).
   - Lazily evaluates and memoizes the named binding within the current branch evaluation.

5. **`eval_date`**
   - Fields: none beyond `op`, `addresses`, optional `step`.
   - Returns the evaluation date (`date`).

6. **`effect_start`**
   - Fields: `target` (required, string: act id or provision address).
   - Reads `versions/*.json`. If `target` matches a diff's `amending_act`, returns `dates.effect_start`. Otherwise, if `target` matches an `address_id` in `adds` or `changes`, returns that entry's own `effect_start` when non-null, else the diff's `dates.effect_start`. Returns an error if no diff carries a non-null `effect_start` for `target`.

7. **`in_effect`**
   - Fields: `target` (required, string: act id or provision address).
   - Evaluates whether `target` is in effect on `eval_date` using `versions/*.json`:
     1. Resolves `eff = effect_start(target)` and its owning act (`amending_act` of the diff defining `target`).
     2. Checks activation: active if `eval_date >= eff`. Otherwise, if `owning_act` or `target` is listed in `overrides.proposal_acts`, the engine applies the text early (including a provision with its own later `effect_start`), sets the `"proposal"` ghost reason, and treats `target` as active. Otherwise returns `false`.
     3. Checks revocations across all diffs `d` and entries `r` in `d.revokes`: ignores entries with `"partial": true`. For any non-partial entry with `r.address_id == target`, let `rev_date = r.effect_start ?? r.revoked_from ?? d.dates.effect_start`. If `rev_date` is present and `eval_date >= rev_date`, returns `false`. If `d.amending_act` is in `overrides.proposal_acts` (when `rev_date` is absent or `eval_date < rev_date`), the engine sets the `"proposal"` ghost reason and returns `false`.
     4. Otherwise returns `true`.
   - **Revocation scope limit:** Version diffs record revocations per provision (`revokes[].address_id`), and entries with `"partial": true` do not extinguish the whole target. Revoking individual provisions does not mark the parent act id revoked unless a diff explicitly records a non-partial revocation for the act id itself. Acts without a version diff record cannot be queried with `effect_start` or `in_effect`.

### 7.2 Exact Integer and Rational Arithmetic (5)

8. **`add`**
   - Fields: `args` (required, array of 2 or more expressions).
   - Sums `int` operands or `amount` operands using checked `i128` arithmetic. Unitless `int` `0` acts as additive zero for `amount`. Adding `amount` values of different units is an error.

9. **`subtract`**
   - Fields: `left`, `right` (required expressions).
   - Computes `left - right` over `int` or `amount` using checked `i128` arithmetic. Unitless `int` `0` acts as additive zero for `amount`. Subtracting `amount` values of different units is an error.

10. **`multiply`**
    - Fields: `left`, `right` (required expressions); `rounding` (optional object `{ "mode": "half_up" | "floor" | "ceiling", "address": string }`).
    - Supports `int * int -> int`, `amount * int -> amount`, `int * amount -> amount`, `ratio * ratio -> ratio`, `amount * ratio -> amount`, and `ratio * amount -> amount`. Preserves the `amount` unit.
    - For `amount * ratio` (and `ratio * amount`), computes `prod = minor * num`. If `prod % den == 0`, returns `Amount { minor: prod / den, unit }`. If `prod % den != 0`, returns an error unless `rounding` is present, in which case the specified rounding mode is applied and `rounding.address` is recorded in the trace.

11. **`min`**
    - Fields: `args` (required, array of 2 or more expressions).
    - Returns the minimum across `int`, `amount`, or `date` operands. Unitless `int` `0` may be compared with `amount`. Mixing `amount` values of different units is an error.

12. **`max`**
    - Fields: `args` (required, array of 2 or more expressions).
    - Returns the maximum across `int`, `amount`, or `date` operands. Unitless `int` `0` may be compared with `amount`. Mixing `amount` values of different units is an error.

### 7.3 Comparisons and Logic (5)

13. **`compare`**
    - Fields: `cmp` (required: `"eq" | "ne" | "lt" | "le" | "gt" | "ge"`), `left`, `right` (required expressions).
    - Compares matching types (`int`, `amount`, `ratio`, `date`, `string`, `bool`). Unitless `int` `0` may be compared with `amount`. Comparing `amount` values of different units is an error. `lt`, `le`, `gt`, `ge` are rejected on `bool`.

14. **`and`**
    - Fields: `args` (required, array of 2 or more boolean expressions).
    - Short-circuit logical conjunction.

15. **`or`**
    - Fields: `args` (required, array of 2 or more boolean expressions).
    - Short-circuit logical disjunction.

16. **`not`**
    - Fields: `arg` (required boolean expression).
    - Logical negation.

17. **`is_null`**
    - Fields: `arg` (required expression).
    - Returns `true` iff `arg` evaluates to `null`.

### 7.4 Sets, Branching, Tables, and Schedules (6)

18. **`contains`**
    - Fields: `collection` (required `string_list` expression), `item` (required `string` expression).
    - Returns `true` iff `item` is a member of `collection`.

19. **`contains_any`**
    - Fields: `collection` (required `string_list` expression), `items` (required `string_list` expression).
    - Returns `true` iff `collection` and `items` share at least one element.

20. **`count`**
    - Fields: `collection` (required `string_list` expression).
    - Returns the number of elements as `int`.

21. **`if`**
    - Fields: `cond` (required `bool` expression), `then` (required expression), `else` (required expression).
    - Evaluates `cond`, then evaluates only `then` or `else`.

22. **`lookup`**
    - Fields: `key` (required `string` expression), `table` (required object mapping string keys to expressions), `default` (optional expression).
    - Evaluates `key`, then evaluates only the matching entry in `table` (or `default` if absent; error if absent with no `default`).

23. **`schedule`**
    - Fields: `date` (required `date` expression), `steps` (required non-empty array of `{ "from"?: <date expr>, "until"?: <date expr>, "value": <expr>, "addresses"?: <array<string>> }`), `default` (optional expression).
    - Scans `steps` in order. A step matches when `(from is absent || date >= from)` and `(until is absent || date <= until)`. Evaluates only the first matching step's `value` (or `default` if none match; error if none match and `default` is absent). Boundary `from` and `until` fields are date expressions, never raw date literals.

### 7.5 Interpretive Fork (1)

24. **`fork`**
    - Fields: `fork_id` (required string matching a record in `forks.jsonl` and an entry in `rule.json` `forks`), `branches` (required non-empty object mapping every branch id in `forks.jsonl` for `fork_id` to an expression).
    - Evaluates only the expression for the active branch selected for `fork_id` in the current evaluation pass, and appends a trace step carrying `fork_id`, `branch_id`, `addresses`, and the evaluated value.

## 8. Forks, Closures, Ghost Values, and Traces

1. **Fork activation.** The engine evaluates each entry in `rule.json` `forks` to produce `active_forks`.
2. **Fork levels and closures.** For each active fork, the engine reads `forks.jsonl` verbatim when a per-subject `subjects` map is present (never deriving or overriding reviewed levels in code). Closure authority is checked against `jurisdiction.json` (`scope == "everyone"`, `operation` in `{"resolve", "prune"}`, and `author` authorized for at least one act in the fork's `provisions`). When `eval_date < closure.valid_from`, the engine reads `pre_closure` unless the closure's act is switched on in `overrides.proposal_acts`, in which case the closure applies with `"proposal"` ghost.
3. **Proposal rules (`overrides.proposal_acts`).**
   - **Unknown or unversioned acts are input errors.** Every act id listed in `overrides.proposal_acts` must match a version diff record (`amending_act`) loaded from `versions/*.json`. Listing an unknown act id, or an act that has no version record in `versions/`, is rejected as an input error.
   - **Act already fully in effect.** Let an act's full effect date be the latest `effect_start` across the diff's `dates.effect_start`, all entries in `adds` and `changes` carrying their own `effect_start`, and all non-partial entries in `revokes` carrying `effect_start` or `revoked_from`. If `eval_date` is on or after that date, the act is already in effect: listing it in `overrides.proposal_acts` changes nothing and adds no ghost.
   - **Act not yet in effect.** If `eval_date` precedes the act's `dates.effect_start` (or if `dates.effect_start` is null), or precedes the own later `effect_start` of any provision in that act's version diff, proposing the act applies its text (including every provision with its own later effect date, and any fork closure carried by that act) and sets the `"proposal"` ghost reason (`ghost: true`, `working_answer: null`).
4. **Ghost rules.** Any evaluation depending on an active level 0 fork (or unmodeled regime) receives `"unsupported"`, any constant or fork override receives `"override"`, and any active proposal (`overrides.proposal: true` or a not-yet-in-effect act in `overrides.proposal_acts`) receives `"proposal"`. `ghost` is `true` whenever `ghost_reasons` is non-empty, and `working_answer` is always `null` when `ghost` is `true`.
5. **Branch evaluations.** Unless unmodeled, the engine computes every combination of active non-closed (or overridden) forks in `branch_evaluations`, keeping closed non-overridden forks fixed on their closed branch.
6. **Trace.** Every evaluation outputs `trace.inputs`, `trace.constants` (every constant evaluated along the active path), and `trace.steps` (every evaluated step with its `addresses`, evaluated value, and when applicable `fork_id` and `branch_id`).

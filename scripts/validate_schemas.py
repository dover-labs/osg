"""Validate all OSG schemas, synthetic fixture files, and schema rejection checks."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator
from referencing import Registry, Resource

REPO_ROOT = Path(__file__).resolve().parent.parent
SCHEMA_DIR = REPO_ROOT / "spec" / "schema"
UTOPIA_DIR = REPO_ROOT / "engine" / "tests" / "fixtures" / "utopia"
UTOPIA_DECISIONS_DIR = (
    REPO_ROOT / "modules" / "decisions" / "tests" / "fixtures" / "utopia_decisions"
)
SCHEMA_ID_PREFIX = "https://doverlabs.xyz/schema/osg/"

EXPECTED_SCHEMAS = (
    "appeal.schema.json",
    "assurance_policy.schema.json",
    "charter.schema.json",
    "closure.schema.json",
    "constant.schema.json",
    "court_flag.schema.json",
    "court_order.schema.json",
    "decision.schema.json",
    "decision_case.schema.json",
    "erratum.schema.json",
    "evidence.schema.json",
    "fault_proof.schema.json",
    "fork.schema.json",
    "inference_proof.schema.json",
    "jurisdiction.schema.json",
    "law_vector.schema.json",
    "model_manifest.schema.json",
    "notarization.schema.json",
    "panel_commit.schema.json",
    "panel_run.schema.json",
    "portal.schema.json",
    "portal_fact.schema.json",
    "postnorm_policy.schema.json",
    "provision.schema.json",
    "result.schema.json",
    "rift_alert.schema.json",
    "rule.schema.json",
    "version_diff.schema.json",
)


def load_validators() -> dict[str, Draft202012Validator]:
    schemas: dict[str, dict[str, Any]] = {}
    registry = Registry()
    for name in EXPECTED_SCHEMAS:
        path = SCHEMA_DIR / name
        schema = json.loads(path.read_text(encoding="utf-8"))
        Draft202012Validator.check_schema(schema)
        expected_id = f"{SCHEMA_ID_PREFIX}{name}"
        if schema.get("$id") != expected_id:
            raise AssertionError(
                f"{name} has $id={schema.get('$id')!r}, expected {expected_id!r}"
            )
        schemas[name] = schema
        res = Resource.from_contents(schema)
        registry = registry.with_resource(expected_id, res)
        registry = registry.with_resource(name, res)
    return {
        name: Draft202012Validator(schema, registry=registry)
        for name, schema in schemas.items()
    }


def _validate_jsonl(path: Path, validator: Draft202012Validator, label: str) -> int:
    count = 0
    for idx, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        if not line.strip():
            continue
        rec = json.loads(line)
        errs = sorted(validator.iter_errors(rec), key=lambda e: list(e.path))
        if errs:
            raise AssertionError(
                f"{label} line {idx} failed schema validation: {errs[0].message} at {list(errs[0].path)}"
            )
        count += 1
    return count


def validate_all() -> dict[str, int]:
    validators = load_validators()
    counts: dict[str, int] = {"schemas": len(validators)}

    counts["provisions"] = _validate_jsonl(
        UTOPIA_DIR / "provisions.jsonl", validators["provision.schema.json"], "provisions.jsonl"
    )
    counts["constants"] = _validate_jsonl(
        UTOPIA_DIR / "constants.jsonl", validators["constant.schema.json"], "constants.jsonl"
    )

    vcount = 0
    for vf in sorted((UTOPIA_DIR / "versions").glob("*.json")):
        validators["version_diff.schema.json"].validate(json.loads(vf.read_text(encoding="utf-8")))
        vcount += 1
    counts["version_diffs"] = vcount

    fcount = 0
    ccount = 0
    for line in (UTOPIA_DIR / "forks.jsonl").read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        rec = json.loads(line)
        validators["fork.schema.json"].validate(rec)
        fcount += 1
        if rec.get("closure") is not None:
            validators["closure.schema.json"].validate(rec["closure"])
            ccount += 1
    counts["forks"] = fcount
    counts["closures"] = ccount

    rule_validator = validators["rule.schema.json"]
    rule_data = json.loads((UTOPIA_DIR / "rule.json").read_text(encoding="utf-8"))
    rule_validator.validate(rule_data)
    counts["rules"] = 1

    bad_key = dict(rule_data, unknown_extra_key=True)
    if rule_validator.is_valid(bad_key):
        raise AssertionError("rule.schema.json failed to reject unknown top-level key")

    bad_op = json.loads(json.dumps(rule_data))
    bad_op["regime"] = {"op": "proposal_active", "addresses": ["act_alpha_2025:art.1"]}
    if rule_validator.is_valid(bad_op):
        raise AssertionError("rule.schema.json failed to reject unknown operator")

    for illegal_lit in (2, "2026-01-01", "5000000.00"):
        bad_lit = json.loads(json.dumps(rule_data))
        bad_lit["regime"] = {"op": "literal", "value": illegal_lit, "addresses": ["act_alpha_2025:art.1"]}
        if rule_validator.is_valid(bad_lit):
            raise AssertionError(
                f"rule.schema.json failed to reject illegal literal {illegal_lit!r}"
            )

    sample_jurisdiction = {
        "id": "utopia",
        "parent": None,
        "official_record": {
            "name": "Utopia Official Gazette",
            "abbreviation": "UOG",
            "description": "Synthetic official record for schema validation.",
            "url": "https://example.invalid/utopia-gazette",
        },
        "act_kinds": [
            {
                "id": "council_order",
                "name": "Council Order",
                "rank": 1,
                "closes_fork": True,
                "description": "Primary binding order.",
            }
        ],
        "authorities": [
            {
                "id": "council_utopia",
                "name": "Utopia Regulatory Council",
                "scope": "Synthetic licensing bond rules.",
                "empowering_provisions": ["act_alpha_2025:art.1"],
                "act_kinds": ["Council Order"],
                "can_close_acts": ["act_alpha_2025", "act_beta_2026"],
            }
        ],
        "tie_rules": [
            {
                "id": "same_publisher_later_prevails",
                "order": 1,
                "description": "Later publication from the same publisher prevails.",
            }
        ],
        "complete": True,
        "incomplete": False,
    }
    validators["jurisdiction.schema.json"].validate(sample_jurisdiction)
    counts["jurisdiction_fixture"] = 1

    sample_evidence = {
        "id": "ev_u01_guide",
        "kind": "commentary",
        "publisher": "Utopia Guild",
        "publisher_type": "law firm",
        "date": "2025-03-01",
        "url": "https://example.invalid/u01",
        "reads": ["act_alpha_2025:art.3"],
        "in_scope_subjects": ["standard"],
        "out_of_scope_subjects": ["exempt"],
        "mode": "states",
        "supports": {"fork_id": "U01_bond_multiplier", "branch": "reduced_rate"},
        "stale": False,
        "quote": "Standard entities apply the reduced rate until Act Beta.",
    }
    validators["evidence.schema.json"].validate(sample_evidence)
    counts["evidence_fixture"] = 1

    sample_erratum = {
        "id": "err_u01_date",
        "source": "Example Commentary",
        "source_url": "https://example.invalid/erratum",
        "official_record": "Utopia Official Gazette",
        "official_answer": "2026-05-20",
        "error": "States publication date as 2026-05-01.",
        "quote": "Published on 2026-05-01.",
        "provisions": ["act_beta_2026:art.1"],
    }
    validators["erratum.schema.json"].validate(sample_erratum)
    counts["erratum_fixture"] = 1

    sample_court_flag = {
        "object": "rule",
        "effect": "suspension",
        "scope": "everyone",
        "interval": {"start": "2026-01-01", "end": None},
        "case": "CASE-0000",
        "source": "https://example.invalid/court-order",
    }
    validators["court_flag.schema.json"].validate(sample_court_flag)
    counts["court_flag_fixture"] = 1

    sample_result = {
        "subject": "standard",
        "subject_assumed": False,
        "date": "2026-03-15",
        "regime": "act_alpha_original",
        "working_answer": {"required_bond_crd": "75000.00"},
        "computed": {"required_bond_crd": "75000.00"},
        "ghost": False,
        "ghost_reason": None,
        "ghost_reasons": [],
        "active_forks": [
            {
                "id": "U01_bond_multiplier",
                "support_level": 2,
                "state": "open",
                "default_branch": "reduced_rate",
                "chosen_branch": "reduced_rate",
                "provisions": ["act_alpha_2025:art.1", "act_alpha_2025:art.3"],
                "branches": ["full_rate", "reduced_rate"],
            }
        ],
        "branch_evaluations": [
            {
                "fork_choices": {"U01_bond_multiplier": "full_rate"},
                "is_default": False,
                "ghost": False,
                "ghost_reason": None,
                "ghost_reasons": [],
                "required_bond_crd": "125000.00",
            },
            {
                "fork_choices": {"U01_bond_multiplier": "reduced_rate"},
                "is_default": True,
                "ghost": False,
                "ghost_reason": None,
                "ghost_reasons": [],
                "required_bond_crd": "75000.00",
            },
        ],
        "court_flags": [],
        "trace": {
            "inputs": [{"field": "entity_class", "value": "standard", "addresses": ["act_alpha_2025:art.1"]}],
            "constants": [
                {
                    "name": "base_bond_crd",
                    "value": "100000.00",
                    "unit": "CRD",
                    "address": "act_alpha_2025:art.1",
                    "overridden": False,
                }
            ],
            "steps": [{"step": "ref", "value": "75000.00", "addresses": ["act_alpha_2025:art.1"]}],
        },
    }
    validators["result.schema.json"].validate(sample_result)
    counts["result_fixture"] = 1

    samples_path = UTOPIA_DECISIONS_DIR / "schema_samples.json"
    if not samples_path.exists():
        raise AssertionError(f"missing Module 02-04 schema samples: {samples_path}")
    module_samples = json.loads(samples_path.read_text(encoding="utf-8"))
    for schema_name, sample in sorted(module_samples.items()):
        v = validators[schema_name]
        v.validate(sample)
        bad_extra = dict(sample, unknown_extra_key=True)
        if v.is_valid(bad_extra):
            raise AssertionError(f"{schema_name} failed to reject unknown extra key")
    counts["module_fixtures"] = len(module_samples)

    unison_path = UTOPIA_DECISIONS_DIR / "unison_schema_samples.json"
    if not unison_path.exists():
        raise AssertionError(f"missing unison governance schema samples: {unison_path}")
    unison_samples = json.loads(unison_path.read_text(encoding="utf-8"))
    unison_map = {
        "model_manifest": "model_manifest.schema.json",
        "inference_proof": "inference_proof.schema.json",
        "panel_commit": "panel_commit.schema.json",
        "fault_proof": "fault_proof.schema.json",
        "rift_alert": "rift_alert.schema.json",
        "law_vector": "law_vector.schema.json",
        "postnorm_policy": "postnorm_policy.schema.json",
    }
    for key, schema_name in sorted(unison_map.items()):
        sample = unison_samples[key]
        v = validators[schema_name]
        v.validate(sample)
        bad_extra = dict(sample, unknown_extra_key=True)
        if v.is_valid(bad_extra):
            raise AssertionError(f"{schema_name} failed to reject unknown extra key")
    counts["unison_fixtures"] = len(unison_map)

    return counts


def main() -> int:
    counts = validate_all()
    summary = " ".join(f"{k}={v}" for k, v in counts.items())
    print(f"SCHEMA_VALIDATION_PASS {summary}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

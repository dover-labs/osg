"""Schema validation, date rules, court flag rules, and specification hygiene tests."""

from __future__ import annotations

import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SPEC_DIR = REPO_ROOT / "spec"
SCHEMA_DIR = SPEC_DIR / "schema"

if str(REPO_ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "scripts"))

from validate_schemas import EXPECTED_SCHEMAS, SCHEMA_ID_PREFIX, load_validators, validate_all  # noqa: E402


def test_all_twenty_eight_schemas_exist_have_canonical_ids_and_validate() -> None:
    actual = sorted(p.name for p in SCHEMA_DIR.glob("*.schema.json"))
    assert actual == sorted(EXPECTED_SCHEMAS)
    for name in actual:
        doc = json.loads((SCHEMA_DIR / name).read_text(encoding="utf-8"))
        assert doc["$id"] == f"{SCHEMA_ID_PREFIX}{name}"
    counts = validate_all()
    assert counts["schemas"] == 28
    assert counts["provisions"] == 6
    assert counts["constants"] == 8
    assert counts["version_diffs"] == 2
    assert counts["forks"] == 1
    assert counts["closures"] == 1
    assert counts["rules"] == 1
    assert counts["module_fixtures"] == 10
    assert counts["unison_fixtures"] == 7


def test_version_diff_schema_allows_null_official_dates() -> None:
    validators = load_validators()
    vdiff_validator = validators["version_diff.schema.json"]

    null_date_sample = {
        "amending_act": "sample_act_2026",
        "target_act": "target_act_2025",
        "title": "Sample Act",
        "dates": {
            "signed": None,
            "published": None,
            "in_force": None,
            "effect_start": None,
            "recorded": "2026-12-12",
        },
        "open_items": [
            "Official source does not state signed, published, in_force, or effect_start."
        ],
        "adds": [],
        "changes": [],
        "revokes": [],
    }
    vdiff_validator.validate(null_date_sample)


def test_court_flag_schema_allows_suspension() -> None:
    validators = load_validators()
    cf_schema = json.loads((SCHEMA_DIR / "court_flag.schema.json").read_text(encoding="utf-8"))
    assert "suspension" in cf_schema["properties"]["effect"]["enum"]
    assert {"effect", "scope", "interval"}.issubset(set(cf_schema["required"]))

    validators["court_flag.schema.json"].validate(
        {
            "object": "rule",
            "effect": "suspension",
            "scope": "everyone",
            "interval": {"start": "2026-06-01", "end": "2026-12-31"},
            "case": "CASE-123",
            "source": "https://example.invalid/order",
        }
    )


def test_spec_typography_is_ascii_clean() -> None:
    for doc_name in (
        "LADDER.md",
        "RULE_FORMAT.md",
        "ASSURANCE.md",
        "PORTALS.md",
        "DECISIONS.md",
        "GOVERNANCE.md",
    ):
        assert (SPEC_DIR / doc_name).exists()
    forbidden_chars = ("\u2014", "\u2013", "\u00a7")
    for path in sorted(SPEC_DIR.rglob("*")):
        if path.is_file():
            text = path.read_text(encoding="utf-8")
            for ch in forbidden_chars:
                assert ch not in text, f"Forbidden character {ch!r} in {path.relative_to(REPO_ROOT)}"

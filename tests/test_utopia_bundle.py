"""Deterministic bundle generation and canonical SHA-256 tests."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
UTOPIA_DIR = REPO_ROOT / "engine" / "tests" / "fixtures" / "utopia"
UTOPIA_JURISDICTION = UTOPIA_DIR / "jurisdiction.json"
EXPECTED_UTOPIA_CANONICAL_SHA256 = (
    "3db7891ff72af7797b38ddf5dad719de9f6aeb99d6d3ecf7b2618e437d195687"
)

if str(REPO_ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "scripts"))

from build_bundle import build_bundle_bytes, compute_bundle_sha256  # noqa: E402


def test_utopia_bundle_is_deterministic_and_matches_canonical_sha256() -> None:
    payload_1, digest_1 = build_bundle_bytes(UTOPIA_DIR, UTOPIA_JURISDICTION)
    payload_2, digest_2 = build_bundle_bytes(UTOPIA_DIR, UTOPIA_JURISDICTION)
    assert payload_1 == payload_2
    assert digest_1 == digest_2
    assert digest_1 == EXPECTED_UTOPIA_CANONICAL_SHA256

    doc = json.loads(payload_1.decode("utf-8"))
    assert doc["bundle_format_version"] == "0.1"
    assert doc["sha256"] == EXPECTED_UTOPIA_CANONICAL_SHA256
    assert sorted(doc["files"].keys()) == [
        "constants_jsonl",
        "evidence_jsonl",
        "forks_jsonl",
        "jurisdiction_json",
        "provisions_jsonl",
        "rule_json",
        "versions",
    ]
    assert compute_bundle_sha256(doc["files"]) == EXPECTED_UTOPIA_CANONICAL_SHA256


def test_build_bundle_cli_writes_exact_bytes(tmp_path: Path) -> None:
    out_file = tmp_path / "utopia.bundle.json"
    cp = subprocess.run(
        [
            sys.executable,
            "-B",
            str(REPO_ROOT / "scripts" / "build_bundle.py"),
            "--slice",
            str(UTOPIA_DIR),
            "--jurisdiction",
            str(UTOPIA_JURISDICTION),
            "--out",
            str(out_file),
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    assert EXPECTED_UTOPIA_CANONICAL_SHA256 in cp.stdout
    expected_bytes, _ = build_bundle_bytes(UTOPIA_DIR, UTOPIA_JURISDICTION)
    assert out_file.read_bytes() == expected_bytes

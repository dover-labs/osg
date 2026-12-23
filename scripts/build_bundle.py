"""Pack one slice and its jurisdiction file into a deterministic JSON bundle.

Identical input bytes always produce identical output bytes, including the
canonical SHA-256 digest specified in web/README.md.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

BUNDLE_FORMAT_VERSION = "0.1"


def _read_lf(path: Path) -> str:
    return path.read_text(encoding="utf-8").replace("\r\n", "\n").replace("\r", "\n")


def compute_bundle_sha256(files: dict[str, Any]) -> str:
    h = hashlib.sha256()

    def feed(name: str, content: str) -> None:
        h.update(name.encode("utf-8"))
        h.update(b"\x00")
        h.update(content.encode("utf-8"))
        h.update(b"\x00")

    feed("jurisdiction.json", files["jurisdiction_json"])
    feed("rule.json", files["rule_json"])
    feed("constants.jsonl", files["constants_jsonl"])
    feed("forks.jsonl", files["forks_jsonl"])
    feed("evidence.jsonl", files["evidence_jsonl"])
    feed("provisions.jsonl", files["provisions_jsonl"])

    for entry in files["versions"]:
        h.update(b"versions/")
        h.update(entry["name"].encode("utf-8"))
        h.update(b"\x00")
        h.update(entry["content"].encode("utf-8"))
        h.update(b"\x00")

    return h.hexdigest()


def build_bundle_bytes(slice_dir: Path, jurisdiction_file: Path) -> tuple[bytes, str]:
    versions_dir = slice_dir / "versions"
    versions: list[dict[str, str]] = []
    if versions_dir.is_dir():
        for vp in sorted(versions_dir.glob("*.json"), key=lambda p: p.name):
            versions.append({"name": vp.name, "content": _read_lf(vp)})

    files: dict[str, Any] = {
        "jurisdiction_json": _read_lf(jurisdiction_file),
        "rule_json": _read_lf(slice_dir / "rule.json"),
        "constants_jsonl": _read_lf(slice_dir / "constants.jsonl"),
        "forks_jsonl": _read_lf(slice_dir / "forks.jsonl"),
        "evidence_jsonl": _read_lf(slice_dir / "evidence.jsonl"),
        "provisions_jsonl": _read_lf(slice_dir / "provisions.jsonl"),
        "versions": versions,
    }

    digest = compute_bundle_sha256(files)
    doc = {
        "bundle_format_version": BUNDLE_FORMAT_VERSION,
        "sha256": digest,
        "files": files,
    }
    encoded = (
        json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n"
    ).encode("utf-8")
    return encoded, digest


def main() -> int:
    parser = argparse.ArgumentParser(description="Build deterministic slice bundle JSON.")
    parser.add_argument("--slice", required=True, type=Path, help="Path to slice directory.")
    parser.add_argument(
        "--jurisdiction", required=True, type=Path, help="Path to jurisdiction JSON file."
    )
    parser.add_argument("--out", required=True, type=Path, help="Output bundle file path.")
    args = parser.parse_args()

    payload, digest = build_bundle_bytes(args.slice, args.jurisdiction)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_bytes(payload)
    print(f"BUNDLE_OK out={args.out} bytes={len(payload)} sha256={digest}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

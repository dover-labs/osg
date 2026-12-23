"""Build browser artifacts into web/dist/ (gitignored)."""

from __future__ import annotations

import argparse
import gzip
import hashlib
import os
import shutil
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
WASM_CRATE = REPO_ROOT / "engine-wasm"
MODULES_MANIFEST = REPO_ROOT / "modules" / "Cargo.toml"
WEB_SRC = REPO_ROOT / "web" / "src"
DEFAULT_DIST = REPO_ROOT / "web" / "dist"
UTOPIA_DIR = REPO_ROOT / "engine" / "tests" / "fixtures" / "utopia"
UTOPIA_JURISDICTION = UTOPIA_DIR / "jurisdiction.json"
WORKBENCH_FIXTURE = (
    REPO_ROOT
    / "modules"
    / "decisions"
    / "tests"
    / "fixtures"
    / "utopia_decisions"
    / "workbench_pack.json"
)
UNISON_WORKBENCH_FIXTURE = (
    REPO_ROOT
    / "modules"
    / "decisions"
    / "tests"
    / "fixtures"
    / "utopia_decisions"
    / "unison_workbench_pack.json"
)

if str(REPO_ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "scripts"))

from build_bundle import build_bundle_bytes  # noqa: E402


def _build_env_with_remapped_paths() -> dict[str, str]:
    env = os.environ.copy()
    flags: list[str] = []
    if env.get("CARGO_ENCODED_RUSTFLAGS"):
        flags.extend(env["CARGO_ENCODED_RUSTFLAGS"].split("\x1f"))
    elif env.get("RUSTFLAGS"):
        flags.extend(env["RUSTFLAGS"].split())
    env.pop("RUSTFLAGS", None)

    home = Path.home()
    cargo_raw = env.get("CARGO_HOME")
    rustup_raw = env.get("RUSTUP_HOME")

    mappings: list[tuple[Path, str]] = [
        (Path(cargo_raw) if cargo_raw else home / ".cargo", "/cargo"),
        (Path(rustup_raw) if rustup_raw else home / ".rustup", "/rustup"),
        (REPO_ROOT, "/src"),
    ]

    cargo_cfg = env.get("OSG_CARGO_CONFIG")
    if cargo_cfg and Path(cargo_cfg).is_file():
        import re

        cfg_paths: list[Path] = []
        for match in re.finditer(r'path\s*=\s*"([^"]+)"', Path(cargo_cfg).read_text(encoding="utf-8")):
            cfg_paths.append(Path(match.group(1)))
        for idx, cfg_path in enumerate(cfg_paths):
            mappings.append((cfg_path, f"/deps/p{idx}"))
        if len(cfg_paths) >= 2:
            try:
                common = Path(os.path.commonpath([str(p.resolve()) for p in cfg_paths]))
                repo_res = REPO_ROOT.resolve()
                if common != repo_res and common not in repo_res.parents:
                    mappings.insert(0, (common, "/deps"))
            except ValueError:
                pass

    for item in env.get("OSG_EXTRA_REMAP_DIRS", "").split(os.pathsep):
        item = item.strip()
        if not item:
            continue
        if "=" in item:
            src_str, dst_prefix = item.rsplit("=", 1)
            mappings.append((Path(src_str), dst_prefix))
        else:
            mappings.append((Path(item), "/deps"))

    seen: set[str] = set()
    for raw_path, target_prefix in mappings:
        candidates = [raw_path]
        try:
            resolved = raw_path.resolve()
            if resolved != raw_path:
                candidates.append(resolved)
        except OSError:
            pass
        for cand in candidates:
            for variant in (str(cand), cand.as_posix()):
                if variant and variant not in seen:
                    seen.add(variant)
                    flags.append(f"--remap-path-prefix={variant}={target_prefix}")

    env["CARGO_ENCODED_RUSTFLAGS"] = "\x1f".join(flags)
    return env


def main() -> int:
    parser = argparse.ArgumentParser(description="Build OSG browser Wasm and Utopia bundle.")
    parser.add_argument(
        "--target-dir",
        type=Path,
        default=None,
        help="Optional Cargo target directory (defaults to engine-wasm/target).",
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=DEFAULT_DIST,
        help="Output directory for built browser artifacts (defaults to web/dist).",
    )
    args = parser.parse_args()

    remapped_env = _build_env_with_remapped_paths()
    cmd = [
        "cargo",
        "build",
        "--manifest-path",
        str(WASM_CRATE / "Cargo.toml"),
        "--release",
        "--locked",
        "--target",
        "wasm32-unknown-unknown",
    ]
    if args.target_dir is not None:
        cmd.extend(["--target-dir", str(args.target_dir)])

    subprocess.run(cmd, check=True, env=remapped_env)

    mod_cmd = [
        "cargo",
        "build",
        "--manifest-path",
        str(MODULES_MANIFEST),
        "--release",
        "--target",
        "wasm32-unknown-unknown",
        "-p",
        "osg-decisions-wasm",
    ]
    cargo_cfg = os.environ.get("OSG_CARGO_CONFIG")
    if cargo_cfg:
        mod_cmd.extend(["--config", cargo_cfg])
    elif (REPO_ROOT / "modules" / "Cargo.lock").exists():
        mod_cmd.append("--locked")
    if args.target_dir is not None:
        mod_cmd.extend(["--target-dir", str(args.target_dir)])
    subprocess.run(mod_cmd, check=True, env=remapped_env)

    target_root = args.target_dir or (
        Path(os.environ["CARGO_TARGET_DIR"])
        if os.environ.get("CARGO_TARGET_DIR")
        else WASM_CRATE / "target"
    )
    mod_target_root = args.target_dir or (
        Path(os.environ["CARGO_TARGET_DIR"])
        if os.environ.get("CARGO_TARGET_DIR")
        else REPO_ROOT / "modules" / "target"
    )
    wasm_src = target_root / "wasm32-unknown-unknown" / "release" / "osg_engine_wasm.wasm"
    if not wasm_src.exists():
        raise FileNotFoundError(f"Expected built wasm at {wasm_src}")
    dec_wasm_src = mod_target_root / "wasm32-unknown-unknown" / "release" / "osg_decisions_wasm.wasm"
    if not dec_wasm_src.exists():
        raise FileNotFoundError(f"Expected built decisions wasm at {dec_wasm_src}")
    if not WORKBENCH_FIXTURE.exists():
        raise FileNotFoundError(f"Expected workbench pack fixture at {WORKBENCH_FIXTURE}")

    out_dir = args.out_dir
    out_dir.mkdir(parents=True, exist_ok=True)
    wasm_dst = out_dir / "osg_engine.wasm"
    js_dst = out_dir / "index.js"
    dts_dst = out_dir / "index.d.ts"
    bundle_dst = out_dir / "utopia.bundle.json"
    dec_wasm_dst = out_dir / "osg_decisions.wasm"
    dec_js_dst = out_dir / "decisions.js"
    dec_dts_dst = out_dir / "decisions.d.ts"
    dec_pack_dst = out_dir / "utopia.decisions.json"

    shutil.copyfile(wasm_src, wasm_dst)
    shutil.copyfile(WEB_SRC / "index.js", js_dst)
    shutil.copyfile(WEB_SRC / "index.d.ts", dts_dst)
    shutil.copyfile(dec_wasm_src, dec_wasm_dst)
    shutil.copyfile(WEB_SRC / "decisions.js", dec_js_dst)
    shutil.copyfile(WEB_SRC / "decisions.d.ts", dec_dts_dst)
    # Compact UTF-8 LF JSON combining Modules 02-04 and Unison Governance fixtures.
    import json
    pack_obj = json.loads(WORKBENCH_FIXTURE.read_text(encoding="utf-8"))
    if UNISON_WORKBENCH_FIXTURE.exists():
        unison_obj = json.loads(UNISON_WORKBENCH_FIXTURE.read_text(encoding="utf-8"))
        pack_obj.update(unison_obj)
    dec_pack_dst.write_bytes(
        (json.dumps(pack_obj, separators=(",", ":"), ensure_ascii=False) + "\n").encode("utf-8")
    )

    bundle_bytes_1, digest_1 = build_bundle_bytes(UTOPIA_DIR, UTOPIA_JURISDICTION)
    bundle_bytes_2, digest_2 = build_bundle_bytes(UTOPIA_DIR, UTOPIA_JURISDICTION)
    if bundle_bytes_1 != bundle_bytes_2 or digest_1 != digest_2:
        raise AssertionError("Bundle builder is not byte-deterministic")
    bundle_dst.write_bytes(bundle_bytes_1)

    for artifact in (
        wasm_dst,
        js_dst,
        dts_dst,
        bundle_dst,
        dec_wasm_dst,
        dec_js_dst,
        dec_dts_dst,
        dec_pack_dst,
    ):
        raw = artifact.read_bytes()
        sha = hashlib.sha256(raw).hexdigest()
        gz_len = len(gzip.compress(raw, compresslevel=9, mtime=0))
        print(
            f"DIST_FILE name={artifact.name} bytes={len(raw)} gzip_bytes={gz_len} sha256={sha}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "..", "..");
const distDir = process.env.OSG_DIST_DIR || path.join(repoRoot, "web", "dist");

const EXPECTED_DIST_FILES = [
  "decisions.d.ts",
  "decisions.js",
  "index.d.ts",
  "index.js",
  "osg_decisions.wasm",
  "osg_engine.wasm",
  "utopia.bundle.json",
  "utopia.decisions.json",
];

function collectPathVariants(rawPaths) {
  const variants = new Set();
  for (const raw of rawPaths) {
    if (!raw || typeof raw !== "string") continue;
    const trimmed = raw.trim().replace(/[\\/]+$/, "");
    if (!trimmed) continue;
    const resolvedCandidates = [trimmed];
    try {
      const real = fs.realpathSync(trimmed).replace(/[\\/]+$/, "");
      if (real && real !== trimmed) {
        resolvedCandidates.push(real);
      }
    } catch {
      // Path may not exist on disk; still scan the raw value.
    }
    for (const candidate of resolvedCandidates) {
      const forward = candidate.replace(/\\/g, "/");
      const backward = candidate.replace(/\//g, "\\");
      const jsonEscaped = backward.replace(/\\/g, "\\\\");
      for (const v of [candidate, forward, backward, jsonEscaped]) {
        if (v.length >= 2) {
          variants.add(v);
        }
      }
    }
  }
  return [...variants].sort();
}

function collectHomeBasenames(rawHomes) {
  const names = new Set();
  for (const raw of rawHomes) {
    if (!raw || typeof raw !== "string") continue;
    const trimmed = raw.trim().replace(/[\\/]+$/, "");
    if (!trimmed) continue;
    const base = path.basename(trimmed);
    if (base && base.length >= 2 && base !== "/" && base !== "\\") {
      names.add(base);
    }
  }
  return [...names].sort();
}

function escapeRegExp(text) {
  return text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function walkFiles(dir) {
  const out = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      out.push(...walkFiles(full));
    } else if (entry.isFile()) {
      out.push(full);
    }
  }
  return out.sort();
}

function collectJsonStrings(value, out) {
  if (typeof value === "string") {
    out.push(value);
    if (value.includes("\n") && value.trimStart().startsWith("{")) {
      for (const line of value.split("\n")) {
        const trimmed = line.trim();
        if (!trimmed.startsWith("{")) continue;
        try {
          collectJsonStrings(JSON.parse(trimmed), out);
        } catch {
          // Already scanned as plain string above.
        }
      }
    }
  } else if (Array.isArray(value)) {
    for (const item of value) {
      collectJsonStrings(item, out);
    }
  } else if (value && typeof value === "object") {
    for (const [k, v] of Object.entries(value)) {
      out.push(k);
      collectJsonStrings(v, out);
    }
  }
}

function buildScanConfig() {
  const envHomes = [
    process.env.HOME,
    process.env.USERPROFILE,
    os.homedir(),
  ].filter(Boolean);

  const envExtraPaths = [
    process.env.CARGO_HOME,
    process.env.RUSTUP_HOME,
  ].filter(Boolean);

  const repoVariants = collectPathVariants([repoRoot]);
  const homeVariants = collectPathVariants([...envHomes, ...envExtraPaths]);
  const homeBasenames = collectHomeBasenames(envHomes);

  return {
    repoVariants,
    homeVariants,
    homeBasenames,
  };
}

function scanBuffer(label, buf, config) {
  const hits = [];
  const raw = buf.toString("latin1");
  const rawLower = raw.toLowerCase();
  const isJson = label.endsWith(".json");

  const driveRegex = isJson
    ? /(?<![A-Za-z0-9_\x80-\xff])[A-Za-z]:(?:\\{1,2}|\/(?!\/))(?:[A-Za-z0-9_.~$-]{2,}|[A-Za-z0-9_.~$-]+[\\/])/g
    : /(?<![A-Za-z0-9_\x80-\xff])[A-Za-z]:(?:\\|\/(?!\/))[A-Za-z0-9_.~$-]/g;

  for (const m of raw.matchAll(driveRegex)) {
    hits.push({ file: label, rule: "drive_letter_path", sample: m[0] });
  }

  if (isJson) {
    const parsed = JSON.parse(buf.toString("utf-8"));
    const decodedStrings = [];
    collectJsonStrings(parsed, decodedStrings);
    const decodedDriveRegex = /(?<![A-Za-z0-9_\p{L}])[A-Za-z]:(?:\\|\/(?!\/))[A-Za-z0-9_.~$-]/gu;
    for (const str of decodedStrings) {
      for (const m of str.matchAll(decodedDriveRegex)) {
        hits.push({ file: label, rule: "drive_letter_path_json", sample: m[0] });
      }
    }
  }

  for (const m of raw.matchAll(/Users(?:\\\\|\\|\/)/gi)) {
    hits.push({ file: label, rule: "users_dir", sample: m[0] });
  }

  for (const m of raw.matchAll(/\/home\//gi)) {
    hits.push({ file: label, rule: "unix_home_dir", sample: m[0] });
  }

  for (const variant of config.repoVariants) {
    if (rawLower.includes(variant.toLowerCase())) {
      hits.push({ file: label, rule: "repo_abs_path", sample: variant });
    }
  }

  for (const variant of config.homeVariants) {
    if (rawLower.includes(variant.toLowerCase())) {
      hits.push({ file: label, rule: "user_home_dir", sample: variant });
    }
  }
  for (const base of config.homeBasenames) {
    const escaped = escapeRegExp(base);
    const segRegex = new RegExp(`(?:\\\\|\\/)${escaped}(?:\\\\|\\/)`, "gi");
    for (const m of raw.matchAll(segRegex)) {
      hits.push({ file: label, rule: "user_home_segment", sample: m[0] });
    }
  }

  return hits;
}

function runSelfTest(config) {
  const driveSample = Buffer.from("panic at Z:\\build\\src\\lib.rs");
  assert.ok(
    scanBuffer("self-test.wasm", driveSample, config).some((h) => h.rule === "drive_letter_path"),
    "Self-test failed to detect drive-letter path",
  );

  const usersWin = Buffer.from("Users\\example\\file.rs");
  assert.ok(
    scanBuffer("self-test.wasm", usersWin, config).some((h) => h.rule === "users_dir"),
    "Self-test failed to detect Users\\",
  );

  const usersPosix = Buffer.from("Users/example/file.rs");
  assert.ok(
    scanBuffer("self-test.wasm", usersPosix, config).some((h) => h.rule === "users_dir"),
    "Self-test failed to detect Users/",
  );

  const unixHome = Buffer.from("/home/example/project/lib.rs");
  assert.ok(
    scanBuffer("self-test.wasm", unixHome, config).some((h) => h.rule === "unix_home_dir"),
    "Self-test failed to detect /home/",
  );

  const repoSample = Buffer.from(`location ${repoRoot}`);
  assert.ok(
    scanBuffer("self-test.wasm", repoSample, config).some((h) => h.rule === "repo_abs_path"),
    "Self-test failed to detect repository absolute path",
  );

  const runtimeHome = process.env.HOME || process.env.USERPROFILE || os.homedir();
  assert.ok(runtimeHome, "Could not resolve current user home folder from environment");
  const homeSample = Buffer.from(`cache ${runtimeHome}`);
  assert.ok(
    scanBuffer("self-test.wasm", homeSample, config).some((h) => h.rule === "user_home_dir"),
    "Self-test failed to detect current user home folder",
  );
}

function main() {
  assert.ok(fs.existsSync(distDir), `Expected dist directory at ${distDir}`);
  const config = buildScanConfig();
  runSelfTest(config);

  const files = walkFiles(distDir);
  const relNames = files.map((f) => path.relative(distDir, f).replace(/\\/g, "/"));
  for (const expected of EXPECTED_DIST_FILES) {
    assert.ok(relNames.includes(expected), `Missing expected built file ${expected}`);
  }

  const allHits = [];
  for (const filePath of files) {
    const rel = path.relative(distDir, filePath).replace(/\\/g, "/");
    const buf = fs.readFileSync(filePath);
    allHits.push(...scanBuffer(rel, buf, config));
  }

  assert.equal(
    allHits.length,
    0,
    `Artifact scan found forbidden path(s) in dist: ${JSON.stringify(allHits)}`,
  );

  console.log(
    `ARTIFACT_SCAN_PASS files_scanned=${files.length} hits=0 files=${JSON.stringify(relNames)}`,
  );
}

main();

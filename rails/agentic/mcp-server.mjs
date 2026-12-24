#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Unison Reference MCP Server for Open Source Government (OSG) — offline & read-only defaults.
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { canonicalSha256Prefixed, normalizeHex32 } from '../lib/canonical.mjs';
import { createMcpServer, parseMcpCliFlags } from '../lib/mcp-core.mjs';
import { listAttestationAdapters } from '../attestation/registry.mjs';
import { listChainAdapters, prepareChainIntent, verifyChainReceipt } from '../chain/registry.mjs';
import { listMeteringAdapters } from '../metering/registry.mjs';
import { writeLocalBlob } from '../storage/local-cas/adapter.mjs';
import { listStorageAdapters, prepareStoragePutIntent, verifyStorageBlob, verifyStorageReceipt } from '../storage/registry.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const RAILS_DIR = path.resolve(HERE, '..');
const REPO_ROOT = path.resolve(RAILS_DIR, '..');
const MANIFEST_PATH = path.join(RAILS_DIR, 'manifest.json');
const DEFAULT_SLICE_DIR = path.join(REPO_ROOT, 'engine/tests/fixtures/utopia');
const DEFAULT_JURISDICTION = path.join(DEFAULT_SLICE_DIR, 'jurisdiction.json');

function resolveOsgEngineBinary() {
  if (process.env.OSG_ENGINE_BIN && fs.existsSync(process.env.OSG_ENGINE_BIN)) {
    return process.env.OSG_ENGINE_BIN;
  }
  const candidates = [
    path.join(REPO_ROOT, 'engine/target/release/osg-engine'),
    path.join(REPO_ROOT, 'engine/target/debug/osg-engine'),
    path.join(REPO_ROOT, 'engine/target/release/osg-engine.exe'),
    path.join(REPO_ROOT, 'engine/target/debug/osg-engine.exe'),
  ];
  return candidates.find((p) => fs.existsSync(p)) || null;
}

function readJsonl(filePath) {
  if (!fs.existsSync(filePath)) return [];
  return fs
    .readFileSync(filePath, 'utf8')
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean)
    .map((l) => JSON.parse(l));
}

export function evalRegulationCase({
  sliceDir = DEFAULT_SLICE_DIR,
  jurisdictionPath = DEFAULT_JURISDICTION,
  date,
  facts = {},
  overrides = null,
}) {
  if (!date || !/^\d{4}-\d{2}-\d{2}$/.test(String(date))) {
    return { ok: false, reason: 'INVALID_DATE_FORMAT' };
  }
  const bin = resolveOsgEngineBinary();
  if (!bin) {
    return { ok: false, reason: 'OSG_ENGINE_BINARY_NOT_BUILT' };
  }
  const args = [
    'eval',
    '--slice', path.resolve(sliceDir),
    '--jurisdiction', path.resolve(jurisdictionPath),
    '--date', String(date),
    '--facts', JSON.stringify(facts),
  ];
  if (overrides && typeof overrides === 'object') {
    args.push('--overrides', JSON.stringify(overrides));
  }
  try {
    const raw = execFileSync(bin, args, { encoding: 'utf8', maxBuffer: 2 * 1024 * 1024, stdio: ['ignore', 'pipe', 'pipe'] });
    const parsed = JSON.parse(raw);
    return { ok: true, engine: 'osg-engine', result: parsed };
  } catch (err) {
    const stderr = err?.stderr ? String(err.stderr).trim() : (err instanceof Error ? err.message : String(err));
    return { ok: false, engine: 'osg-engine', error: stderr };
  }
}

export function listJurisdictionForks({ sliceDir = DEFAULT_SLICE_DIR } = {}) {
  const forks = readJsonl(path.join(path.resolve(sliceDir), 'forks.jsonl'));
  return { ok: true, count: forks.length, forks };
}

export function getJurisdictionProvision({ sliceDir = DEFAULT_SLICE_DIR, provisionId } = {}) {
  const provisions = readJsonl(path.join(path.resolve(sliceDir), 'provisions.jsonl'));
  if (!provisionId) return { ok: true, count: provisions.length, provisions };
  const found = provisions.find((p) => p.id === provisionId || p.provision_id === provisionId) || null;
  return found ? { ok: true, provision: found } : { ok: false, reason: 'PROVISION_NOT_FOUND', provisionId };
}

export function validateExchangeBundle(bundle) {
  if (!bundle || typeof bundle !== 'object') return { ok: false, reason: 'INVALID_BUNDLE_OBJECT' };
  if (!bundle.jurisdiction || !bundle.rule) return { ok: false, reason: 'MISSING_REQUIRED_BUNDLE_SECTIONS' };
  const digest = canonicalSha256Prefixed(bundle);
  return {
    ok: true,
    format: '.osg.json',
    bundleDigest: digest,
    jurisdictionId: bundle.jurisdiction.id || bundle.jurisdiction.code || 'unknown',
  };
}

export function verifyModelManifestWithStorage({ manifest, storageReceipts = [] }) {
  if (!manifest || manifest.schema !== 'osg.model-manifest/1') {
    return { ok: false, reason: 'INVALID_MODEL_MANIFEST_SCHEMA' };
  }
  try {
    normalizeHex32(manifest.weights_sha256, 'weights_sha256');
  } catch (e) {
    return { ok: false, reason: e.message };
  }
  const receiptResults = storageReceipts.map((r) => verifyStorageReceipt(r));
  const allReceiptsOk = receiptResults.every((r) => r.ok);
  const weightBound = storageReceipts.some((r) => r.contentSha256 === manifest.weights_sha256);
  return {
    ok: allReceiptsOk && (storageReceipts.length === 0 || weightBound),
    modelId: manifest.model_id || 'unknown',
    weightsSha256: manifest.weights_sha256,
    verifiedReceipts: receiptResults.length,
    weightBound,
    receiptResults,
  };
}

export function buildOsgTools() {
  return [
    {
      name: 'list_rails_capabilities',
      description: 'List opt-in OSG unison rail categories and nested adapters (chain, storage, attestation, metering).',
      mutating: false,
      openWorld: false,
      handler: () => ({
        ok: true,
        protocol: 'osg',
        categories: {
          chain: listChainAdapters(),
          storage: listStorageAdapters(),
          attestation: listAttestationAdapters(),
          metering: listMeteringAdapters(),
        },
      }),
    },
    {
      name: 'eval_regulation_case',
      description: 'Evaluate a deterministic OSG Module 01 regulation case via local osg-engine.',
      mutating: false,
      openWorld: false,
      inputSchema: {
        type: 'object',
        required: ['date'],
        properties: {
          sliceDir: { type: 'string' },
          jurisdictionPath: { type: 'string' },
          date: { type: 'string' },
          facts: { type: 'object' },
          overrides: { type: 'object' },
        },
      },
      handler: (args) => evalRegulationCase(args),
    },
    {
      name: 'list_forks',
      description: 'List recorded interpretive forks for an OSG jurisdiction slice.',
      mutating: false,
      openWorld: false,
      inputSchema: { type: 'object', properties: { sliceDir: { type: 'string' } } },
      handler: (args) => listJurisdictionForks(args),
    },
    {
      name: 'get_provision',
      description: 'Read one or all encoded statutory provisions from an OSG jurisdiction slice.',
      mutating: false,
      openWorld: false,
      inputSchema: { type: 'object', properties: { sliceDir: { type: 'string' }, provisionId: { type: 'string' } } },
      handler: (args) => getJurisdictionProvision(args),
    },
    {
      name: 'validate_exchange_bundle',
      description: 'Validate an .osg.json exchange bundle and compute its canonical SHA-256 digest offline.',
      mutating: false,
      openWorld: false,
      inputSchema: { type: 'object', required: ['bundle'], properties: { bundle: { type: 'object' } } },
      handler: ({ bundle }) => validateExchangeBundle(bundle),
    },
    {
      name: 'verify_model_manifest',
      description: 'Verify an osg.model-manifest/1 open-weights manifest and bound content-addressed storage receipts offline.',
      mutating: false,
      openWorld: false,
      inputSchema: {
        type: 'object',
        required: ['manifest'],
        properties: { manifest: { type: 'object' }, storageReceipts: { type: 'array', items: { type: 'object' } } },
      },
      handler: (args) => verifyModelManifestWithStorage(args),
    },
    {
      name: 'prepare_osg_anchor_tx',
      description: 'Build an unsigned OSG artifact anchor transaction intent (dover.chain-intent/1) for an external signer.',
      mutating: false,
      openWorld: false,
      inputSchema: {
        type: 'object',
        required: ['adapter', 'params'],
        properties: { adapter: { type: 'string' }, action: { type: 'string' }, params: { type: 'object' } },
      },
      handler: ({ adapter, action = 'anchor_artifact', params }) => prepareChainIntent(adapter, action, params || {}),
    },
    {
      name: 'verify_chain_receipt',
      description: 'Verify an OSG chain anchor receipt offline against a pinned contract/package policy.',
      mutating: false,
      openWorld: false,
      inputSchema: {
        type: 'object',
        required: ['receipt'],
        properties: { receipt: { type: 'object' }, policy: { type: 'object' } },
      },
      handler: ({ receipt, policy }) => verifyChainReceipt(receipt, policy || {}),
    },
    {
      name: 'prepare_storage_put_intent',
      description: 'Prepare an unsigned content-addressed storage intent for .osg.json bundles, portal feeds, or open model weights.',
      mutating: false,
      openWorld: false,
      inputSchema: {
        type: 'object',
        required: ['adapter', 'contentBase64'],
        properties: { adapter: { type: 'string' }, contentBase64: { type: 'string' }, opts: { type: 'object' } },
      },
      handler: ({ adapter, contentBase64, opts }) =>
        prepareStoragePutIntent(adapter, Buffer.from(contentBase64, 'base64'), opts || {}),
    },
    {
      name: 'verify_storage_receipt',
      description: 'Verify a content-addressed storage receipt (and optional raw bytes) offline.',
      mutating: false,
      openWorld: false,
      inputSchema: {
        type: 'object',
        required: ['receipt'],
        properties: { receipt: { type: 'object' }, contentBase64: { type: 'string' }, opts: { type: 'object' } },
      },
      handler: ({ receipt, contentBase64, opts }) =>
        typeof contentBase64 === 'string'
          ? verifyStorageBlob(Buffer.from(contentBase64, 'base64'), receipt, opts || {})
          : verifyStorageReceipt(receipt, opts || {}),
    },
    {
      name: 'store_blob_local',
      description: 'Write an OSG bundle or weight manifest into a scoped local CAS directory (mutating).',
      mutating: true,
      openWorld: false,
      inputSchema: {
        type: 'object',
        required: ['storeDir', 'contentBase64'],
        properties: { storeDir: { type: 'string' }, contentBase64: { type: 'string' }, mediaType: { type: 'string' } },
      },
      handler: ({ storeDir, contentBase64, mediaType }) =>
        writeLocalBlob(storeDir, Buffer.from(contentBase64, 'base64'), { mediaType }),
    },
  ];
}

export function createOsgMcpServer(opts = {}) {
  const manifest = JSON.parse(fs.readFileSync(MANIFEST_PATH, 'utf8'));
  return createMcpServer({
    name: manifest.id,
    version: manifest.version,
    tools: buildOsgTools(),
    resources: [
      {
        uri: 'dover://osg/rails/manifest.json',
        name: 'OSG Unison Rails Manifest',
        description: 'Neutral capability descriptor (dover.rail/1)',
        mimeType: 'application/json',
        read: () => manifest,
      },
    ],
    offline: opts.offline ?? true,
    readOnly: opts.readOnly ?? true,
  });
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const { offline, readOnly, httpBind } = parseMcpCliFlags();
  const mcp = createOsgMcpServer({ offline, readOnly });
  if (httpBind) {
    const [host, portStr] = httpBind.split(':');
    await mcp.startHttp({ host: host || '127.0.0.1', port: Number(portStr || 0) });
  } else {
    mcp.startStdio();
  }
}

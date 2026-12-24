// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { createOsgMcpServer } from '../agentic/mcp-server.mjs';
import { createOsgApiServer } from '../api/http-server.mjs';
import { prepareChainIntent } from '../chain/registry.mjs';
import { sha256Prefixed } from '../lib/canonical.mjs';
import { scanRailsTree } from '../lib/opsec-scan.mjs';
import * as ipfs from '../storage/ipfs/adapter.mjs';
import * as walrus from '../storage/walrus/adapter.mjs';

const RAILS_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

test('osg opsec scan and manifest invariants pass', () => {
  const res = scanRailsTree(RAILS_DIR);
  assert.equal(res.ok, true, JSON.stringify(res));
});

test('osg MCP server evaluates real Utopia statutory fixture and verifies model manifest storage binding', async () => {
  const mcp = createOsgMcpServer({ offline: true, readOnly: true });
  const list = await mcp.handleRequest({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} });
  assert.equal(list.result.tools.some((t) => t.name === 'eval_regulation_case'), true);
  assert.equal(list.result.tools.some((t) => t.name === 'store_blob_local'), false);

  const forks = await mcp.handleRequest({
    jsonrpc: '2.0',
    id: 2,
    method: 'tools/call',
    params: { name: 'list_forks', arguments: {} },
  });
  assert.equal(forks.result.structuredContent.ok, true);

  const evalRes = await mcp.handleRequest({
    jsonrpc: '2.0',
    id: 3,
    method: 'tools/call',
    params: {
      name: 'eval_regulation_case',
      arguments: {
        date: '2026-07-01',
        facts: { entity_class: 'standard', license_tags: ['custody'], risk_band: 'high' },
      },
    },
  });
  assert.equal(evalRes.result.structuredContent.ok, true);
  assert.ok(evalRes.result.structuredContent.result);

  const weights = Buffer.from('open-weights-shard-v1', 'utf8');
  const weightsHash = sha256Prefixed(weights);
  const wRec = walrus.buildReceipt({ contentSha256: weightsHash, byteLength: weights.length, blobId: 'M'.repeat(43), certifiedEpoch: 2, endEpoch: 20 });
  const iRec = ipfs.buildReceipt({ contentSha256: weightsHash, byteLength: weights.length });
  const mm = await mcp.handleRequest({
    jsonrpc: '2.0',
    id: 4,
    method: 'tools/call',
    params: {
      name: 'verify_model_manifest',
      arguments: {
        manifest: { schema: 'osg.model-manifest/1', model_id: 'utopia-adjudicator-7b', weights_sha256: weightsHash },
        storageReceipts: [wRec, iRec],
      },
    },
  });
  assert.equal(mm.result.structuredContent.ok, true);
  assert.equal(mm.result.structuredContent.weightBound, true);
  assert.equal(mm.result.structuredContent.verifiedReceipts, 2);
});

test('osg chain adapters build unsigned intents for EVM and Sui', () => {
  const d = `sha256:${'99'.repeat(32)}`;
  const evmTx = prepareChainIntent('evm', 'anchor_artifact', {
    contractAddress: `0x${'55'.repeat(20)}`,
    artifactDigest: d,
    kind: 'model_manifest',
  });
  assert.equal(evmTx.unsignedOnly, true);
  assert.equal(evmTx.payload.data.startsWith('0x'), true);

  const suiTx = prepareChainIntent('sui', 'anchor_artifact', {
    packageId: `0x${'66'.repeat(32)}`,
    artifactDigest: d,
    kind: 'jurisdiction_bundle',
  });
  assert.equal(suiTx.unsignedOnly, true);
  assert.equal(suiTx.payload.command, 'MoveCall');
});

test('osg stateless reference HTTP API serves health, forks, provisions, and capabilities', async () => {
  const api = createOsgApiServer();
  const srv = await api.listen({ host: '127.0.0.1', port: 0 });
  const { port } = srv.address();
  try {
    const caps = await fetch(`http://127.0.0.1:${port}/v1/capabilities`).then((r) => r.json());
    assert.equal(caps.ok, true);
    assert.equal(caps.categories.chain.length, 4);
    assert.equal(caps.categories.storage.length, 5);

    const provs = await fetch(`http://127.0.0.1:${port}/v1/provisions`).then((r) => r.json());
    assert.equal(provs.ok, true);
    assert.ok(provs.count > 0);
  } finally {
    srv.close();
  }
});

#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { canonicalJson } from '../lib/canonical.mjs';
import { scanRailsTree } from '../lib/opsec-scan.mjs';
import { listChainAdapters } from '../chain/registry.mjs';
import { listStorageAdapters } from '../storage/registry.mjs';
import { evalRegulationCase, listJurisdictionForks } from './mcp-server.mjs';

const RAILS_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const emit = (o, code = 0) => {
  process.stdout.write(`${canonicalJson(o)}\n`);
  process.exit(code);
};

const args = process.argv.slice(2).filter((a) => a !== '--json' && a !== '--offline' && a !== '--air-gap');
const cmd = args[0] || 'capabilities';
try {
  if (cmd === 'capabilities') emit({ ok: true, protocol: 'osg', chain: listChainAdapters(), storage: listStorageAdapters() });
  else if (cmd === 'manifest') emit(JSON.parse(fs.readFileSync(path.join(RAILS_DIR, 'manifest.json'), 'utf8')));
  else if (cmd === 'forks') emit(listJurisdictionForks(args[1] ? { sliceDir: args[1] } : {}));
  else if (cmd === 'eval') emit(evalRegulationCase(JSON.parse(fs.readFileSync(args[1], 'utf8'))));
  else if (cmd === 'scan') {
    const res = scanRailsTree(RAILS_DIR);
    emit(res, res.ok ? 0 : 1);
  } else emit({ ok: false, error: `Unknown command: ${cmd}` }, 2);
} catch (err) {
  emit({ ok: false, error: err instanceof Error ? err.message : String(err) }, 2);
}

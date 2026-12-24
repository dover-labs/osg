// SPDX-License-Identifier: Apache-2.0
import { canonicalSha256Prefixed, isNonNegativeInt, normalizeHex32 } from '../../lib/canonical.mjs';

const SUI_ID_RE = /^0x[0-9a-fA-F]{1,64}$/;
const KIND_MAP = { jurisdiction_bundle: 1, model_manifest: 2, rift_alert: 3 };

export function describe() {
  return {
    id: 'sui',
    category: 'chain',
    airGapCompatible: true,
    unsignedOnly: true,
    noSpendKeys: true,
    modules: ['osg_anchor::anchor'],
    summary: 'Unsigned Sui Move PTB intent builder for OSG bundles, model manifests, and rift alerts.',
  };
}

export function prepareIntent(action, params = {}) {
  const network = String(params.network || 'sui:mainnet');
  const packageId = String(params.packageId || '');
  if (!SUI_ID_RE.test(packageId)) throw new Error('packageId must be a valid 0x Sui package ID');
  if (action !== 'anchor_artifact') throw new Error(`Unsupported OSG Sui action: ${action}`);
  const kindNum = typeof params.kind === 'number' ? params.kind : KIND_MAP[String(params.kind || 'jurisdiction_bundle')];
  if (![1, 2, 3].includes(kindNum)) throw new Error('kind must be jurisdiction_bundle (1), model_manifest (2), or rift_alert (3)');

  const target = `${packageId.toLowerCase()}::anchor::anchor_artifact`;
  const body = {
    schema: 'dover.chain-intent/1',
    category: 'chain',
    adapter: 'sui',
    protocol: 'osg',
    action,
    unsignedOnly: true,
    network,
    target,
    payload: {
      command: 'MoveCall',
      target,
      typeArguments: [],
      arguments: [
        { kind: 'pure', type: 'vector<u8>', valueHex: `0x${normalizeHex32(params.artifactDigest, 'artifactDigest')}` },
        { kind: 'pure', type: 'u8', value: String(kindNum) },
        { kind: 'pure', type: 'vector<u8>', valueHex: `0x${normalizeHex32(params.jurisdictionHash || '0'.repeat(64), 'jurisdictionHash')}` },
        { kind: 'object', objectId: '0x6' },
      ],
    },
  };
  return { ...body, intentDigest: canonicalSha256Prefixed(body) };
}

export function verifyReceipt(receipt, policy = {}) {
  if (!receipt || receipt.adapter !== 'sui' || receipt.protocol !== 'osg') {
    return { ok: false, reason: 'INVALID_RECEIPT_ADAPTER' };
  }
  if (!SUI_ID_RE.test(String(receipt.package || ''))) return { ok: false, reason: 'INVALID_PACKAGE_ID' };
  if (policy.pinnedPackage && receipt.package.toLowerCase() !== String(policy.pinnedPackage).toLowerCase()) {
    return { ok: false, reason: 'PACKAGE_NOT_PINNED' };
  }
  if (!isNonNegativeInt(receipt.anchoredMs) || receipt.anchoredMs === 0) return { ok: false, reason: 'MISSING_ANCHORED_TIME' };
  return { ok: true, adapter: 'sui', protocol: 'osg', artifactDigest: receipt.artifactDigest, anchoredMs: receipt.anchoredMs };
}

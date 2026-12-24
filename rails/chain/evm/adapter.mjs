// SPDX-License-Identifier: Apache-2.0
import { canonicalSha256Prefixed, isNonNegativeInt, normalizeHex32 } from '../../lib/canonical.mjs';
import { encodeAbiCall, evmEventTopic } from '../../lib/keccak256.mjs';

const EVM_ADDR_RE = /^0x[0-9a-fA-F]{40}$/;
export const ARTIFACT_ANCHORED_TOPIC0 = evmEventTopic('OsgArtifactAnchored(bytes32,uint8,bytes32,uint64,address)');
const KIND_MAP = { jurisdiction_bundle: 1, model_manifest: 2, rift_alert: 3 };

export function describe() {
  return {
    id: 'evm',
    category: 'chain',
    airGapCompatible: true,
    unsignedOnly: true,
    noSpendKeys: true,
    contracts: ['OsgGovernanceAnchor'],
    eventTopic0: { OsgArtifactAnchored: ARTIFACT_ANCHORED_TOPIC0 },
    summary: 'Unsigned EVM OSG artifact anchor calldata builder and receipt verifier.',
  };
}

export function prepareIntent(action, params = {}) {
  const network = String(params.network || 'eip155:1');
  const contractAddress = String(params.contractAddress || '');
  if (!EVM_ADDR_RE.test(contractAddress)) throw new Error('contractAddress must be a 20-byte 0x hex address');
  if (action !== 'anchor_artifact') throw new Error(`Unsupported OSG EVM action: ${action}`);

  const kindNum = typeof params.kind === 'number' ? params.kind : KIND_MAP[String(params.kind || 'jurisdiction_bundle')];
  if (![1, 2, 3].includes(kindNum)) throw new Error('kind must be jurisdiction_bundle (1), model_manifest (2), or rift_alert (3)');
  const artifactDigest = normalizeHex32(params.artifactDigest, 'artifactDigest');
  const jurisdictionHash = normalizeHex32(params.jurisdictionHash || '0'.repeat(64), 'jurisdictionHash');

  const method = 'anchorArtifact(bytes32,uint8,bytes32)';
  const calldata = encodeAbiCall(method, [
    { type: 'bytes32', value: artifactDigest },
    { type: 'uint8', value: BigInt(kindNum) },
    { type: 'bytes32', value: jurisdictionHash },
  ]);

  const body = {
    schema: 'dover.chain-intent/1',
    category: 'chain',
    adapter: 'evm',
    protocol: 'osg',
    action,
    unsignedOnly: true,
    network,
    target: contractAddress.toLowerCase(),
    payload: { to: contractAddress.toLowerCase(), value: '0x0', method, data: calldata, expectedTopic0: ARTIFACT_ANCHORED_TOPIC0 },
  };
  return { ...body, intentDigest: canonicalSha256Prefixed(body) };
}

export function verifyReceipt(receipt, policy = {}) {
  if (!receipt || receipt.adapter !== 'evm' || receipt.protocol !== 'osg') {
    return { ok: false, reason: 'INVALID_RECEIPT_ADAPTER' };
  }
  try {
    normalizeHex32(receipt.artifactDigest, 'artifactDigest');
    normalizeHex32(receipt.txHash, 'txHash');
  } catch (e) {
    return { ok: false, reason: e.message };
  }
  if (!EVM_ADDR_RE.test(String(receipt.contract || ''))) return { ok: false, reason: 'INVALID_CONTRACT' };
  if (policy.pinnedContract && receipt.contract.toLowerCase() !== String(policy.pinnedContract).toLowerCase()) {
    return { ok: false, reason: 'CONTRACT_NOT_PINNED' };
  }
  if (!isNonNegativeInt(receipt.anchoredMs) || receipt.anchoredMs === 0) return { ok: false, reason: 'MISSING_ANCHORED_TIME' };
  return { ok: true, adapter: 'evm', protocol: 'osg', artifactDigest: receipt.artifactDigest, anchoredMs: receipt.anchoredMs };
}

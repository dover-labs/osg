// SPDX-License-Identifier: Apache-2.0
// OSG Sui binding: permissionless anchor for jurisdiction bundles, model manifests, and rift alerts.
module osg_anchor::anchor;

use sui::clock::Clock;
use sui::event;

const EBadHash: u64 = 0;
const EBadKind: u64 = 1;

public struct OsgArtifactAnchored has copy, drop {
    artifact_digest: vector<u8>,
    kind: u8,
    jurisdiction_hash: vector<u8>,
    anchored_ms: u64,
    sender: address,
}

public fun anchor_artifact(
    artifact_digest: vector<u8>,
    kind: u8,
    jurisdiction_hash: vector<u8>,
    clock: &Clock,
    ctx: &TxContext,
) {
    assert!(artifact_digest.length() == 32 && jurisdiction_hash.length() == 32, EBadHash);
    assert!(kind >= 1 && kind <= 3, EBadKind);
    event::emit(OsgArtifactAnchored {
        artifact_digest,
        kind,
        jurisdiction_hash,
        anchored_ms: clock.timestamp_ms(),
        sender: ctx.sender(),
    });
}

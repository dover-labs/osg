// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

/// @title OsgGovernanceAnchor
/// @notice Permissionless unison anchor for OSG jurisdiction bundles, AI model manifests, and rift alerts.
contract OsgGovernanceAnchor {
    error ZeroDigest();
    error InvalidArtifactKind();
    error AlreadyAnchored(bytes32 digest);

    // 1 = jurisdiction_bundle (.osg.json), 2 = model_manifest (osg.model-manifest/1), 3 = rift_alert (osg.rift-alert/1)
    struct AnchorEntry {
        uint8 kind;
        bytes32 jurisdictionHash;
        uint64 anchoredMs;
        address sender;
    }

    mapping(bytes32 => AnchorEntry) public anchors;

    event OsgArtifactAnchored(
        bytes32 indexed artifactDigest,
        uint8 indexed kind,
        bytes32 indexed jurisdictionHash,
        uint64 anchoredMs,
        address sender
    );

    function anchorArtifact(bytes32 artifactDigest, uint8 kind, bytes32 jurisdictionHash) external {
        if (artifactDigest == bytes32(0)) revert ZeroDigest();
        if (kind < 1 || kind > 3) revert InvalidArtifactKind();
        if (anchors[artifactDigest].anchoredMs != 0) revert AlreadyAnchored(artifactDigest);

        uint64 nowMs = uint64(block.timestamp) * 1000;
        anchors[artifactDigest] = AnchorEntry({
            kind: kind,
            jurisdictionHash: jurisdictionHash,
            anchoredMs: nowMs,
            sender: msg.sender
        });
        emit OsgArtifactAnchored(artifactDigest, kind, jurisdictionHash, nowMs, msg.sender);
    }
}

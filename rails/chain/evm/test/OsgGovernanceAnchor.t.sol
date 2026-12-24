// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import "../OsgGovernanceAnchor.sol";

/// @notice Zero-dependency Foundry test suite for OsgGovernanceAnchor.
contract OsgGovernanceAnchorTest {
    function testAnchorAndRejectInvalidKind() public {
        OsgGovernanceAnchor g = new OsgGovernanceAnchor();
        bytes32 d = keccak256("bundle-1");
        g.anchorArtifact(d, 1, keccak256("utopia"));

        (bool okBadKind,) = address(g).call(
            abi.encodeWithSelector(OsgGovernanceAnchor.anchorArtifact.selector, keccak256("bundle-2"), uint8(9), keccak256("utopia"))
        );
        require(!okBadKind, "invalid kind must revert");
    }
}

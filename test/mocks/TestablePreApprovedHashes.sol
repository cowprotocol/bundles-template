// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8;

import {PreApprovedHashes} from "../../src/PreApprovedHashes.sol";

/// @notice Testable version of PreApprovedHashes that exposes internal functions
contract TestablePreApprovedHashes is PreApprovedHashes {
    function consumeHash(address owner, bytes32 hash) external {
        _consumePreApprovedHash(owner, hash);
    }
}

// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8;

import {CowWrapper, ICowSettlement} from "../CowWrapper.sol";

/// @title Empty Wrapper
/// @author CoW Foundation
/// @notice Minimal example wrapper that adds no logic and passes straight through to the next step in the chain
contract EmptyWrapper is CowWrapper {
    /// @notice A human readable label for this wrapper
    string public constant override name = "Empty Wrapper"; // solhint-disable-line const-name-snakecase

    /// @notice Constructs a new EmptyWrapper
    /// @param settlement_ The CoW settlement contract
    constructor(ICowSettlement settlement_) CowWrapper(settlement_) {} // solhint-disable-line no-empty-blocks

    function _wrap(bytes calldata settleData, bytes calldata, bytes calldata remainingWrapperData) internal override {
        _next(settleData, remainingWrapperData);
    }

    // forge-lint: disable-next-item(empty-block)
    /// @notice Accepts any wrapper data, since this wrapper does not use it
    /// @param wrapperData The wrapper-specific data (ignored)
    function validateWrapperData(bytes calldata wrapperData) external pure override {} // solhint-disable-line no-empty-blocks
}

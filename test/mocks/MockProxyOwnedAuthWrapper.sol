// SPDX-License-Identifier: MIT OR Apache-2.0
// solhint-disable one-contract-per-file
pragma solidity ^0.8;

import {IERC1271} from "openzeppelin-contracts/contracts/interfaces/IERC1271.sol";
import {ICowSettlement} from "src/CowWrapper.sol";
import {BasicAuthWrapper, WrapperParams} from "src/examples/BasicAuthWrapper.sol";

/// @dev A per-user smart account that holds the user's funds and delegates order validation to the wrapper,
///      as in "funding option 2" of `docs/CowAuthWrapper.md`.
contract ForwardingProxy is IERC1271 {
    // solhint-disable-next-line immutable-vars-naming
    IERC1271 public immutable wrapper;

    constructor(IERC1271 wrapper_) {
        wrapper = wrapper_;
    }

    function isValidSignature(bytes32 digest, bytes calldata signature) external view returns (bytes4) {
        return wrapper.isValidSignature(digest, signature);
    }
}

/// @dev `BasicAuthWrapper` where each user's orders are owned by their `ForwardingProxy`.
contract ProxyOwnedAuthWrapper is BasicAuthWrapper {
    mapping(address user => address proxy) public proxyOf;

    constructor(ICowSettlement settlement) BasicAuthWrapper(settlement) {}

    function setProxy(address user, address proxy) external {
        proxyOf[user] = proxy;
    }

    function _settlementOrderOwner(bytes calldata, bytes calldata wrapperParams)
        internal
        view
        override
        returns (address)
    {
        return proxyOf[abi.decode(wrapperParams, (WrapperParams)).target];
    }
}

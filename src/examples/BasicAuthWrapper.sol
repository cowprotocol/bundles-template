// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8;

import {CowAuthWrapper} from "../CowAuthWrapper.sol";
import {ICowSettlement} from "../CowWrapper.sol";

struct WrapperParams {
    address target;
    uint128 amount;
    string label;
}

// solhint-disable gas-small-strings

// EIP-712 description of the above WrapperParams structure.

// Type name, passed to CowAuthWrapper as `paramsTypeName`.
string constant WRAPPER_PARAMS_TYPE_NAME = "WrapperParams";

// Type definition: it must start with `WRAPPER_PARAMS_TYPE_NAME`. Passed to CowAuthWrapper as the only entry of
// `paramsTypeDefs`, since WrapperParams references no other struct type.
string constant WRAPPER_PARAMS_STRUCT_DEF = "WrapperParams(address target,uint128 amount,string label)";

// Type hash: the keccak256 of `WRAPPER_PARAMS_STRUCT_DEF`.
bytes32 constant WRAPPER_PARAMS_TYPE_HASH = keccak256("WrapperParams(address target,uint128 amount,string label)");

// solhint-enable gas-small-strings

// Human readable name of this wrapper, used both as `name()` and as the EIP-712 domain name users see when signing.
string constant WRAPPER_NAME = "Basic Auth Demo Wrapper";
// EIP-712 domain version of this wrapper.
string constant WRAPPER_VERSION = "1";

/// @title Basic Auth Wrapper
/// @author CoW Foundation
/// @notice Example auth wrapper: emits the data in WrapperParams
contract BasicAuthWrapper is CowAuthWrapper {
    /// @notice Emitted once the authorized params have been verified for the wrapped order
    /// @param amount The `WrapperParams.amount` the owner signed over
    /// @param message A message containing the `WrapperParams.label` the owner signed over
    event AuthedData(uint128 indexed amount, string message);

    /// @notice Constructs a new BasicAuthWrapper
    /// @param settlement The CoW settlement contract
    constructor(ICowSettlement settlement)
        CowAuthWrapper(WRAPPER_NAME, WRAPPER_VERSION, WRAPPER_PARAMS_TYPE_NAME, _paramsTypeDefs(), settlement)
    {}

    /// @dev The definitions of `WrapperParams` and of every struct type it references (none).
    function _paramsTypeDefs() private pure returns (string[] memory defs) {
        defs = new string[](1);
        defs[0] = WRAPPER_PARAMS_STRUCT_DEF;
    }

    /// @notice A human readable label for this wrapper
    /// @return The wrapper name
    function name() external pure returns (string memory) {
        return WRAPPER_NAME;
    }

    /// @inheritdoc CowAuthWrapper
    /// @notice Returns the EIP-712 encoded `WrapperParams`, whose keccak256 is `hashStruct(WrapperParams)`.
    /// @param wrapperData The raw `abi.encode(WrapperParams)` params
    function _wrapperSigningData(bytes calldata wrapperData) internal pure override returns (bytes memory) {
        WrapperParams memory params = abi.decode(wrapperData, (WrapperParams));

        // Everything is re-encoded verbatim except `params.label`, which is a dynamic length string we should keccak instead.
        return abi.encode(WRAPPER_PARAMS_TYPE_HASH, params.target, params.amount, keccak256(bytes(params.label)));
    }

    /// @inheritdoc CowAuthWrapper
    /// @notice Emits `AuthedData` with the authorized params, then continues the wrapper chain.
    /// @param settleData The settlement calldata, forwarded to `_next`
    /// @param wrapperData The authorized `abi.encode(WrapperParams)` params
    /// @param remaining The wrapper data for any wrappers further down the chain
    function _authedWrap(bytes calldata settleData, bytes calldata wrapperData, bytes calldata remaining)
        internal
        override
    {
        WrapperParams memory params = abi.decode(wrapperData, (WrapperParams));

        // In a real wrapper execution logic would end up here
        emit AuthedData(params.amount, string(abi.encodePacked("Trusted data! ", params.label)));

        _next(settleData, remaining);
    }

    /// @inheritdoc CowAuthWrapper
    /// @notice Returns `WrapperParams.target`, the account that must authorize the order.
    function _authorizingOwner(bytes calldata, bytes calldata wrapperParams) internal pure override returns (address) {
        return abi.decode(wrapperParams, (WrapperParams)).target;
    }

    /// @notice Required function from CowWrapper interface. A view function for off-chain systems to quickly
    /// confirm if the wrapper data is valid.
    /// @param data The wrapper data to validate; reverts with `InvalidWrapperData` if it is malformed
    function validateWrapperData(bytes calldata data) external pure override {
        // solhint-disable-next-line gas-strict-inequalities
        require(data.length >= 32 + 384 + 65, InvalidWrapperData(data));
        abi.decode(data[32 + 384 + 65:], (WrapperParams));
    }
}

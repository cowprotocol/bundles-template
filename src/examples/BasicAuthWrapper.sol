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

// EIP-712 type hash of the above WrapperParams structure.
bytes32 constant WRAPPER_PARAMS_TYPE_HASH = keccak256("WrapperParams(address target,uint128 amount,string label)");

// EIP-712 definition of the `WrapperAndAppData` envelope struct (up to and including its own closing
// parentheses), passed to CowAuthWrapper as `wrapperStructDef`. Its second field references `WrapperParams`.
string constant WRAPPER_AND_APP_DATA_STRUCT_DEF = "WrapperAndAppData(bytes32 nestedAppData,WrapperParams wrapperData)";

// The referenced struct definitions the envelope depends on, passed to CowAuthWrapper as `referencedTypeDefs`.
// Here that is just `WrapperParams`.
string constant WRAPPER_PARAMS_STRUCT_DEF = "WrapperParams(address target,uint128 amount,string label)";

// Type hash of the WrapperAndAppData envelope (including its referenced sub-type). Its effectively the concatenation of
// WRAPPER_PARAMS_TYPE_HASH and WRAPPER_AND_DATA_STRUCT_DEF
bytes32 constant WRAPPER_AND_APP_DATA_TYPE_HASH = keccak256(
    "WrapperAndAppData(bytes32 nestedAppData,WrapperParams wrapperData)WrapperParams(address target,uint128 amount,string label)"
);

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
        CowAuthWrapper(
            WRAPPER_NAME, WRAPPER_VERSION, WRAPPER_AND_APP_DATA_STRUCT_DEF, _referencedTypeDefs(), settlement
        )
    {}

    /// @dev The struct definitions referenced by `WRAPPER_AND_APP_DATA_STRUCT_DEF`.
    function _referencedTypeDefs() private pure returns (string[] memory defs) {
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
        WrapperParams memory params = _decodeParams(wrapperData);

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
        WrapperParams memory params = _decodeParams(wrapperData);

        // In a real wrapper execution logic would end up here
        emit AuthedData(params.amount, string(abi.encodePacked("Trusted data! ", params.label)));

        _next(settleData, remaining);
    }

    /// @inheritdoc CowAuthWrapper
    /// @notice Returns `WrapperParams.target`, the account that must authorize the order.
    function _authorizingOwner(bytes calldata, bytes calldata wrapperParams) internal pure override returns (address) {
        return _decodeParams(wrapperParams).target;
    }

    /// @notice Required function from CowWrapper interface. A view function for off-chain systems to quickly
    /// confirm if the wrapper data is valid.
    /// @param data The wrapper data to validate; reverts with `InvalidWrapperData` if it is malformed
    function validateWrapperData(bytes calldata data) external pure override {
        // solhint-disable-next-line gas-strict-inequalities
        require(data.length >= 32 + 384 + 65, InvalidWrapperData(data));
        _decodeParams(data[32 + 384 + 65:]);
    }

    /// @notice Decodes the raw wrapper params.
    /// @param wrapperParams The parameters, encoded as they are passed to the wrapper. 
    /// @return The decoded params
    function _decodeParams(bytes calldata wrapperParams) private pure returns (WrapperParams memory) {
        return abi.decode(wrapperParams, (WrapperParams));
    }
}

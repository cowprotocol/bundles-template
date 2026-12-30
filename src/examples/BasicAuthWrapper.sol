// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8;

import {CowAuthLibrary, CowAuthWrapper} from "../CowAuthWrapper.sol";
import {ICowSettlement} from "../CowWrapper.sol";

struct WrapperParams {
    address target;
    uint128 amount;
    string label;
}

// solhint-disable gas-small-strings

// EIP-712 definition of the above WrapperParams structure.
string constant WRAPPER_PARAMS_STRUCT_DEF = "WrapperParams(address target,uint128 amount,string label)";

// solhint-enable gas-small-strings

// EIP-712 type name of WrapperParams, from which `CowAuthLibrary.wrapperAndAppDataTypeDef` builds the envelope
// `WrapperAndAppData(bytes32 nestedAppData,WrapperParams wrapperData)`.
string constant WRAPPER_PARAMS_TYPE_NAME = "WrapperParams";

// The EIP-712 type hash of WrapperParams, passed to CowAuthWrapper. It must not be named like the CowAuthWrapper
// immutables (e.g. `WRAPPER_PARAMS_TYPE_HASH`): inside the contract, those names refer to the inherited immutables,
// which are still unset while the constructor arguments are evaluated. The two type hashes that include the envelope
// are computed in the contract, as `CowAuthLibrary.wrapperAndAppDataTypeDef` can't initialize a constant.
bytes32 constant WRAPPER_PARAMS_STRUCT_TYPE_HASH = keccak256(bytes(WRAPPER_PARAMS_STRUCT_DEF));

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
            WRAPPER_NAME,
            WRAPPER_VERSION,
            _orderTypeHash(),
            _wrapperAndAppDataTypeHash(),
            WRAPPER_PARAMS_STRUCT_TYPE_HASH,
            settlement
        )
    {}

    /// @dev The EIP-712 type hash of the `Order` struct whose `appData` is the envelope
    // Inputs are compile-time constants and EIP-712 type strings are plain concatenations by definition.
    // forge-lint: disable-next-item(encode-packed-collision)
    function _orderTypeHash() private pure returns (bytes32) {
        return keccak256(
            abi.encodePacked(
                CowAuthLibrary.AUTH_WRAPPER_ORDER_TYPE_STRING,
                CowAuthLibrary.wrapperAndAppDataTypeDef(WRAPPER_PARAMS_TYPE_NAME),
                WRAPPER_PARAMS_STRUCT_DEF
            )
        );
    }

    /// @dev The EIP-712 type hash of the `WrapperAndAppData` envelope, followed by the `WrapperParams` definition.
    // Inputs are compile-time constants and EIP-712 type strings are plain concatenations by definition.
    // forge-lint: disable-next-item(encode-packed-collision)
    function _wrapperAndAppDataTypeHash() private pure returns (bytes32) {
        return keccak256(
            abi.encodePacked(
                CowAuthLibrary.wrapperAndAppDataTypeDef(WRAPPER_PARAMS_TYPE_NAME), WRAPPER_PARAMS_STRUCT_DEF
            )
        );
    }

    /// @notice A human readable label for this wrapper
    /// @return The wrapper name
    function name() external pure returns (string memory) {
        return WRAPPER_NAME;
    }

    /// @inheritdoc CowAuthWrapper
    /// @notice Returns the EIP-712 `encodeData` of `WrapperParams` (without the type hash).
    /// @param wrapperData The raw `abi.encode(WrapperParams)` params
    function _wrapperEncodeData(bytes calldata wrapperData) internal pure override returns (bytes memory) {
        WrapperParams memory params = _decodeParams(wrapperData);

        // Everything is re-encoded verbatim except `params.label`, which is a dynamic length string we should keccak instead.
        return abi.encode(params.target, params.amount, keccak256(bytes(params.label)));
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
        require(data.length >= CowAuthLibrary.WRAPPER_PARAMS_OFFSET, InvalidWrapperData(data));
        _decodeParams(data[CowAuthLibrary.WRAPPER_PARAMS_OFFSET:]);
    }

    /// @notice Decodes the raw wrapper params.
    /// @param wrapperParams The parameters, encoded as they are passed to the wrapper.
    /// @return The decoded params
    function _decodeParams(bytes calldata wrapperParams) private pure returns (WrapperParams memory) {
        return abi.decode(wrapperParams, (WrapperParams));
    }
}

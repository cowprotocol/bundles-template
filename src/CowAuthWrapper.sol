// SPDX-License-Identifier: MIT OR Apache-2.0
// solhint-disable one-contract-per-file
pragma solidity ^0.8;

import {CowWrapper, ICowSettlement} from "./CowWrapper.sol";
import {PreApprovedHashes} from "./PreApprovedHashes.sol";
import {IERC1271} from "openzeppelin-contracts/contracts/interfaces/IERC1271.sol";
import {IERC5267} from "openzeppelin-contracts/contracts/interfaces/IERC5267.sol";
import {ECDSA} from "openzeppelin-contracts/contracts/utils/cryptography/ECDSA.sol";
import {EIP712} from "openzeppelin-contracts/contracts/utils/cryptography/EIP712.sol";
import {IERC165} from "openzeppelin-contracts/contracts/utils/introspection/IERC165.sol";

/// @title CoW Auth Wrapper Library
/// @author CoW Foundation
/// @notice EIP-712 helpers shared by auth wrappers
library CowAuthLibrary {
    // EIP-712 type strings are inherently longer than 32 bytes.
    // solhint-disable gas-small-strings

    /// @dev Canonical CoW `Order` type hash.
    bytes32 internal constant SETTLEMENT_ORDER_TYPE_HASH = keccak256(
        "Order(address sellToken,address buyToken,address receiver,uint256 sellAmount,uint256 buyAmount,uint32 validTo,bytes32 appData,uint256 feeAmount,string kind,bool partiallyFillable,string sellTokenBalance,string buyTokenBalance)"
    );

    /// @dev The EIP-712 definition of the `Order` struct whose `appData` is a `WrapperAndAppData` envelope. The
    ///      `ORDER_PLUS_WRAPPER_AND_APP_DATA_TYPE_HASH` of a wrapper is the keccak256 of this definition followed by
    ///      the definitions of `WrapperAndAppData` and of every struct type it references, sorted by name.
    string internal constant SETTLEMENT_ORDER_TYPE_STRING =
        "Order(address sellToken,address buyToken,address receiver,uint256 sellAmount,uint256 buyAmount,uint32 validTo,WrapperAndAppData wrapperAndAppData,uint256 feeAmount,string kind,bool partiallyFillable,string sellTokenBalance,string buyTokenBalance)";

    // solhint-enable gas-small-strings

    // Layout of an auth wrapper's `wrapperData`:
    //
    //   0               32                          416              481
    //   ┌───────────────┬───────────────────────────┬────────────────┬─────────────────────┐
    //   │ nestedAppData │ orderData                 │ signature      │ wrapperParams       │
    //   │ bytes32       │ CoW order, 12 × 32 bytes, │ r ‖ s ‖ v      │ any encoding chosen │
    //   │               │ EIP-712 encoded           │ (v == 0: use a │ by the concrete     │
    //   │               │                           │ pre-approval)  │ wrapper             │
    //   └───────────────┴───────────────────────────┴────────────────┴─────────────────────┘

    /// @dev Length of `nestedAppData`, the ordinary CoW app-data hash.
    uint256 internal constant NESTED_APP_DATA_LENGTH = 32;
    /// @dev Length of `orderData`, the EIP-712 encoded CoW order: 12 fields of 32 bytes each.
    uint256 internal constant ORDER_DATA_LENGTH = 12 * 32;
    /// @dev Length of `signature`, the owner's authorization `r(32) ‖ s(32) ‖ v(1)`.
    uint256 internal constant SIGNATURE_LENGTH = 65;
    /// @dev Offset of `orderData` in the wrapper data.
    uint256 internal constant ORDER_DATA_OFFSET = NESTED_APP_DATA_LENGTH;
    /// @dev Offset of `signature` in the wrapper data: `ORDER_DATA_OFFSET + ORDER_DATA_LENGTH`.
    uint256 internal constant SIGNATURE_OFFSET = 416;
    /// @dev Offset of the wrapper-specific params in the wrapper data: `SIGNATURE_OFFSET + SIGNATURE_LENGTH`.
    uint256 internal constant WRAPPER_PARAMS_OFFSET = 481;

    /// @notice Builds the EIP-712 definition of the `WrapperAndAppData` envelope around a wrapper's params type.
    /// @param paramsTypeName The type name of the wrapper's params struct, e.g. `WrapperParams`
    /// @return The string `WrapperAndAppData(bytes32 nestedAppData,<paramsTypeName> wrapperData)`
    function wrapperAndAppDataTypeDef(string memory paramsTypeName) internal pure returns (string memory) {
        // solhint-disable-next-line gas-small-strings
        return string.concat("WrapperAndAppData(bytes32 nestedAppData,", paramsTypeName, " wrapperData)");
    }
}

/// @title CoW Auth Wrapper Interface
/// @author CoW Foundation
/// @notice EIP-712 hashes and app-data helpers for CowAuthWrapper orders. The wrapper's EIP-712 domain name and
///         version can be read through EIP-5267 `eip712Domain()`.
interface ICowAuthWrapper is IERC1271, IERC5267 {
    /// @notice The EIP-712 domain separator of this wrapper, used for the wrapper order digest
    function WRAPPER_DOMAIN_SEPARATOR() external view returns (bytes32);

    /// @notice The EIP-712 type hash of the wrapper's params struct (including referenced types)
    function WRAPPER_PARAMS_TYPE_HASH() external view returns (bytes32);

    /// @notice The EIP-712 type hash of the `WrapperAndAppData` envelope (including referenced types)
    function WRAPPER_AND_APP_DATA_TYPE_HASH() external view returns (bytes32);

    /// @notice The EIP-712 type hash of the `Order` struct whose `appData` is a `WrapperAndAppData` envelope
    function ORDER_PLUS_WRAPPER_AND_APP_DATA_TYPE_HASH() external view returns (bytes32);

    /// @notice Computes the `orderAppData` a CoW order must carry to settle through this wrapper
    /// @param nestedAppData The ordinary CoW app-data document (hashed with keccak256 by the implementation)
    /// @param wrapperParams The raw wrapper-specific params
    /// @return The `hashStruct(WrapperAndAppData)` value for the order's `appData` field
    function computeOrderAppData(string calldata nestedAppData, bytes calldata wrapperParams)
        external
        view
        returns (bytes32);
}

/// @title CoW Auth Wrapper Base Contract
/// @author CoW Foundation
/// @notice Abstract wrapper that binds its wrapper data into the order's `appData` and only lets the
///         settlement fill an order the authorizing owner signed or pre-approved for this wrapper.
abstract contract CowAuthWrapper is CowWrapper, PreApprovedHashes, EIP712, IERC1271, IERC165 {
    error Unauthorized(address);
    /// @dev The order's on-chain `appData` field does not match the WrapperAndAppData envelope derived from
    ///      the (trusted) wrapperData — the solver's params are not the ones the user signed over.
    error OrderAppDataMismatch(bytes32 computed, bytes32 orderAppData);
    /// @dev `wrapperData` handed to `_wrap` is shorter than `nestedAppData(32) ‖ orderData(384) ‖ signature(65)`.
    error InvalidWrapperData(bytes wrapperData);
    /// @dev `isValidSignature` was invoked for a digest `_wrap` never committed in this transaction, or it
    /// doesn't originate from the expected `_settlementOrderOwner`.
    error UnknownOrder(bytes32 orderDigest);
    /// @dev After settlement returned, the order this wrapper authorized was not actually filled
    error OrderNotFilled(bytes32 settlementOrderDigest);

    /// @dev Transient-storage namespace for recalling orders which have been approved during isValidSignature
    // solhint-disable-next-line gas-small-strings
    bytes32 private constant _PENDING_WRAPPER_DIGEST_NS = keccak256("CowAuthWrapper.pending.wrapperOrderDigest");

    /// @notice The EIP-712 domain separator of this wrapper, used for the wrapper order digest
    bytes32 public immutable WRAPPER_DOMAIN_SEPARATOR;
    /// @notice The settlement contract's EIP-712 domain separator, cached at construction
    bytes32 public immutable SETTLEMENT_DOMAIN_SEPARATOR;
    /// @notice The EIP-712 type hash of the `Order` struct whose `appData` is a `WrapperAndAppData` envelope
    bytes32 public immutable ORDER_PLUS_WRAPPER_AND_APP_DATA_TYPE_HASH;
    /// @notice The EIP-712 type hash of the `WrapperAndAppData` envelope (including referenced types)
    bytes32 public immutable WRAPPER_AND_APP_DATA_TYPE_HASH;
    /// @notice The EIP-712 type hash of the wrapper's params struct (including referenced types)
    bytes32 public immutable WRAPPER_PARAMS_TYPE_HASH;

    /// @notice Builds the EIP-712 domain separators and type hashes for this wrapper
    /// @param domainName The EIP-712 domain `name` of this wrapper, shown to users in their wallet when signing.
    ///        It should identify the concrete wrapper, e.g. `"My Lending Wrapper"`.
    /// @param domainVersion The EIP-712 domain `version` of this wrapper, e.g. `"1"`
    /// @param orderPlusWrapperAndAppDataTypeHash The EIP-712 type hash of the `Order` struct whose `appData` is a `WrapperAndAppData`
    ///        envelope
    /// @param wrapperAndAppDataTypeHash The EIP-712 type hash of the `WrapperAndAppData` envelope
    /// @param wrapperParamsTypeHash The EIP-712 type hash of the wrapper's params struct
    /// @param settlement The CoW settlement contract
    /// @dev Implementations should supply the domain and type hashes from constants. settlement is supplied by
    ///      the deployer of the contract. The type hashes are not checked here: a wrong one makes every order
    ///      through the wrapper fail to validate, so check them in tests against `vm.eip712HashType`.
    constructor(
        string memory domainName,
        string memory domainVersion,
        bytes32 orderPlusWrapperAndAppDataTypeHash,
        bytes32 wrapperAndAppDataTypeHash,
        bytes32 wrapperParamsTypeHash,
        ICowSettlement settlement
    ) CowWrapper(settlement) EIP712(domainName, domainVersion) {
        WRAPPER_DOMAIN_SEPARATOR = _domainSeparatorV4();
        SETTLEMENT_DOMAIN_SEPARATOR = SETTLEMENT.domainSeparator();
        ORDER_PLUS_WRAPPER_AND_APP_DATA_TYPE_HASH = orderPlusWrapperAndAppDataTypeHash;
        WRAPPER_AND_APP_DATA_TYPE_HASH = wrapperAndAppDataTypeHash;
        WRAPPER_PARAMS_TYPE_HASH = wrapperParamsTypeHash;
    }

    /// @inheritdoc IERC165
    /// @dev Advertises the auth-wrapper capability so backends can distinguish it from a plain CowWrapper.
    ///      `virtual` so concrete wrappers may advertise additional interfaces.
    function supportsInterface(bytes4 interfaceId) public pure virtual override returns (bool) {
        return interfaceId == type(ICowAuthWrapper).interfaceId || interfaceId == type(IERC1271).interfaceId
            || interfaceId == type(IERC165).interfaceId;
    }

    /// @notice CoW wrapper entry point for an auth-wrapped order.
    /// @dev Unpacks the relevant data, authorizes it through _commitOrder, calls _authedWrap
    ///      with the validated signedWrapperData, and validates that the settlement actually executed
    ///      the order with a check on the filledAmount.
    /// @param settleData The settle calldata, forwarded unchanged
    /// @param wrapperData `nestedAppData(32) ‖ orderData(384) ‖ signature(65) ‖ wrapperParams`
    /// @param remainingWrapperData The wrapper data for the rest of the chain
    function _wrap(bytes calldata settleData, bytes calldata wrapperData, bytes calldata remainingWrapperData)
        internal
        override
    {
        // solhint-disable-next-line gas-strict-inequalities
        require(wrapperData.length >= CowAuthLibrary.WRAPPER_PARAMS_OFFSET, InvalidWrapperData(wrapperData));

        // Unpack
        bytes calldata signature = wrapperData[CowAuthLibrary.SIGNATURE_OFFSET:CowAuthLibrary.WRAPPER_PARAMS_OFFSET];
        bytes calldata wrapperParams = wrapperData[CowAuthLibrary.WRAPPER_PARAMS_OFFSET:];

        // Perform the validations
        (bytes memory orderUid, uint256 filledBefore, bytes32 settlementOrderDigest) = _commitOrder(
            wrapperData[CowAuthLibrary.ORDER_DATA_OFFSET:CowAuthLibrary.SIGNATURE_OFFSET],
            wrapperParams,
            bytes32(wrapperData[:CowAuthLibrary.NESTED_APP_DATA_LENGTH]),
            signature
        );

        // Execute this wrapper's payload operation and continue the chain
        _authedWrap(settleData, wrapperParams, remainingWrapperData);

        // Confirm the settlement actually filled the order we expected.
        require(SETTLEMENT.filledAmount(orderUid) > filledBefore, OrderNotFilled(settlementOrderDigest));
    }

    /// @notice Authorizes the order being wrapped and commits it for the upcoming `isValidSignature` call
    /// @dev Validates the order against the wrapper params, verifies the owner's authorization over the
    ///      wrapper-domain order digest, records that digest in transient storage (keyed by the settlement digest
    ///      GPv2 will pass to `isValidSignature`), and returns the GPv2 orderUid plus its current filled amount
    ///      so `_wrap` can confirm the order was actually executed.
    /// @param orderData The 384-byte order orderData.
    /// @param wrapperParams The raw wrapper-specific params.
    /// @param nestedAppData The ordinary CoW app-data hash committed inside the WrapperAndAppData envelope.
    /// @param signature The 65-byte `[r ‖ s ‖ v]` owner authorization over the wrapper order digest. `v == 0`
    ///        selects the pre-approved-hash path.
    /// @return orderUid The GPv2 order UID `settlementOrderDigest ‖ owner ‖ validTo`
    /// @return filledBefore The settlement's `filledAmount` for the order before settling
    /// @return settlementOrderDigest The order digest as recognized by the settlement contract
    function _commitOrder(
        bytes calldata orderData,
        bytes calldata wrapperParams,
        bytes32 nestedAppData,
        bytes calldata signature
    ) private returns (bytes memory orderUid, uint256 filledBefore, bytes32 settlementOrderDigest) {
        // Verify that the nestedAppData corresponds with the appData in the order
        {
            bytes32 orderAppData = _computeOrderAppData(nestedAppData, wrapperParams);
            bytes32 orderAppDataInOrder = bytes32(orderData[6 * 32:7 * 32]);
            require(orderAppData == orderAppDataInOrder, OrderAppDataMismatch(orderAppData, orderAppDataInOrder));
        }

        // Recompute the settlement- and wrapper-domain order digests from the order data.
        bytes32 wrapperOrderDigest;
        (settlementOrderDigest, wrapperOrderDigest) = _computeOrderDigests(orderData);

        // Verify the wrapperOrderDigest was signed by _authorizingOwner
        {
            address owner = _authorizingOwner(orderData, wrapperParams);
            if (signature[64] == 0) {
                // no ECDSA signature provided, so it has to be a pre-approved hash
                require(isHashPreApproved(owner, wrapperOrderDigest), Unauthorized(owner));
            } else {
                address signer = ECDSA.recoverCalldata(wrapperOrderDigest, signature);
                require(signer == owner, Unauthorized(signer));
                // The owner can revoke a signed order with `setPreApprovedHash(wrapperOrderDigest, false)`.
                require(
                    preApprovedHashes[owner][wrapperOrderDigest] != CONSUMED, AlreadyConsumed(owner, wrapperOrderDigest)
                );
            }
        }

        // Authorize the settlementOrderDigest for trading
        address settlementOrderOwner = _settlementOrderOwner(orderData, wrapperParams);
        {
            bytes32 digestSlot = _pendingSlot(settlementOrderDigest, settlementOrderOwner);
            // solhint-disable-next-line no-inline-assembly
            assembly {
                tstore(digestSlot, wrapperOrderDigest)
            }
        }

        // We also need the order UID to check the order trade status
        orderUid = abi.encodePacked(
            settlementOrderDigest, settlementOrderOwner, uint32(uint256(bytes32(orderData[32 * 5:32 * 6])))
        );
        filledBefore = SETTLEMENT.filledAmount(orderUid);
    }

    /// @notice Computes the `orderAppData` (`hashStruct(WrapperAndAppData)`) that the CoW order MUST carry in
    ///         its `appData` field to settle through this wrapper, given the `nestedAppData ‖ wrapperParams`
    ///         commitment tuple.
    /// @param nestedAppData The ordinary CoW app-data document hashed with keccak256
    /// @param wrapperParams The raw wrapper-specific params
    /// @return The `hashStruct(WrapperAndAppData)` value for the order's `appData` field
    function computeOrderAppData(string calldata nestedAppData, bytes calldata wrapperParams)
        external
        view
        returns (bytes32)
    {
        return _computeOrderAppData(keccak256(bytes(nestedAppData)), wrapperParams);
    }

    /// @dev Hashes the `WrapperAndAppData` envelope into the `orderAppData`:
    ///      keccak256(WRAPPER_AND_APP_DATA_TYPE_HASH ‖ nestedAppData ‖ hashStruct(params)), where
    ///      hashStruct(params) = keccak256(WRAPPER_PARAMS_TYPE_HASH ‖ _wrapperEncodeData(wrapperParams)).
    function _computeOrderAppData(bytes32 nestedAppData, bytes calldata wrapperParams) internal view returns (bytes32) {
        bytes32 wrapperParamsHash =
            keccak256(abi.encodePacked(WRAPPER_PARAMS_TYPE_HASH, _wrapperEncodeData(wrapperParams)));
        return keccak256(abi.encodePacked(WRAPPER_AND_APP_DATA_TYPE_HASH, nestedAppData, wrapperParamsHash));
    }

    /// @notice Supplied by implementation contracts to execute the payload of the wrapper.
    /// By the time this function has called, the `wrapperData` has been verified to be signed by the owner.
    /// @param settleData The settlement calldata
    /// @param wrapperData This wrapper's own (already authorized) params
    /// @param remainingWrapperData The wrapper data for any wrappers further down the chain
    function _authedWrap(bytes calldata settleData, bytes calldata wrapperData, bytes calldata remainingWrapperData)
        internal
        virtual;

    /// @notice Returns the EIP-712 `encodeData` of the wrapper's params, i.e. what `hashStruct` hashes after the
    ///         type hash: `hashStruct(params) = keccak256(WRAPPER_PARAMS_TYPE_HASH ‖ _wrapperEncodeData(params))`.
    /// @dev Do NOT include the type hash: the base contract prefixes `WRAPPER_PARAMS_TYPE_HASH`. Per EIP-712,
    ///      atomic fields (address, bool, uintN, intN, bytesN) are inlined as 32-byte words, and every string,
    ///      bytes, array (fixed-size included) and nested struct is replaced by its hash. If the params have only
    ///      atomic fields and are `abi.encode`d, the raw `wrapperData` already is the `encodeData` and can be
    ///      returned unchanged.
    ///      The returned value must cover all of `wrapperData`: any byte left out can be changed by the solver.
    /// @param wrapperData The raw wrapper-specific params
    /// @return The EIP-712 `encodeData` of the params, without the type hash
    function _wrapperEncodeData(bytes calldata wrapperData) internal view virtual returns (bytes memory);

    /// @notice Returns the account that must have authorized the order currently being wrapped
    function _authorizingOwner(
        /* orderData */
        bytes calldata,
        /* wrapperParams */
        bytes calldata
    )
        internal
        view
        virtual
        returns (address);

    /// @notice Returns the account that CoW Protocol treats as the order's owner — the EIP-1271 verifier GPv2
    ///         calls `isValidSignature` on, and the account GPv2 pulls the order's sell tokens from.
    /// @dev In most cases, `address(this)` should be returned by this function. However, if a smart contract
    ///      account which is simply forwarding its order validation via `isValidSignature`, then the appropriate
    ///      smart contract account address should be returned instead.
    ///
    ///      SECURITY: `isValidSignature` accepts an order only for the owner returned here, and it identifies the
    ///      owner as its caller. However, if multiple users are authorized to trade from the same `_settlementOrderOwner`,
    ///      any authenticated owner could send funds from any other owner. Do not share multiple authorized accounts for a single
    ///      `_settlementOrderOwner`.
    function _settlementOrderOwner(
        bytes calldata,
        /* orderData */
        bytes calldata /* wrapperParams */
    )
        internal
        view
        virtual
        returns (address)
    {
        return address(this);
    }

    /// @notice Recomputes the settlement- and wrapper-domain EIP-712 order digests from an order's orderData.
    /// @dev A large portion of this was copied from `GPv2Signer`'s `ecdsaRecover`: the wrapper-domain digest
    ///      is the same shape a regular CoW signature uses, except the domain separator is this wrapper's.
    ///      Using a distinct domain separator prevents an order signed for the wrapper from being replayed as
    ///      a plain CoW order (and vice-versa). Both digests are computed here because `_wrap` needs the
    ///      settlement one (to build the orderUid / key the transient commitment that GPv2 will look up) and
    ///      the wrapper one (what the user actually signs, verified in `isValidSignature`).
    /// @param orderData The 384-byte order data (12 fields * 32 bytes). Its string fields (kind,
    ///        sellTokenBalance, buyTokenBalance) are assumed already pre-hashed to bytes32 per EIP-712.
    /// @return settlementOrderDigest The digest GPv2 recognizes (settlement domain separator).
    /// @return wrapperOrderDigest The digest the order owner signs / pre-approves (wrapper domain separator).
    function _computeOrderDigests(bytes calldata orderData)
        internal
        view
        returns (bytes32 settlementOrderDigest, bytes32 wrapperOrderDigest)
    {
        // Copy the calldata order data into memory so we can prefix the EIP-712 type hash in place.
        bytes memory orderDataMem = orderData;
        bytes32 settlementTypeHash = CowAuthLibrary.SETTLEMENT_ORDER_TYPE_HASH;
        bytes32 wrapperTypeHash = ORDER_PLUS_WRAPPER_AND_APP_DATA_TYPE_HASH;
        bytes32 settlementStructHash;
        bytes32 wrapperStructHash;

        // NOTE: Compute the EIP-712 order struct hash in place. As suggested in the EIP proposal, noting the
        // order struct has 12 fields, prefixing the type hash gives `(1 + 12) * 32 = 416` bytes to hash.
        // <https://github.com/ethereum/EIPs/blob/master/EIPS/eip-712.md#rationale-for-encodedata>
        // solhint-disable-next-line no-inline-assembly
        assembly {
            let originalLength := mload(orderDataMem)
            mstore(orderDataMem, settlementTypeHash)
            settlementStructHash := keccak256(orderDataMem, 416)
            mstore(orderDataMem, wrapperTypeHash)
            wrapperStructHash := keccak256(orderDataMem, 416)
            mstore(orderDataMem, originalLength)
        }

        bytes32 settlementDomainSeparator = SETTLEMENT_DOMAIN_SEPARATOR;
        bytes32 wrapperDomainSeparator = WRAPPER_DOMAIN_SEPARATOR;

        bytes memory message = abi.encodePacked("\x19\x01", wrapperDomainSeparator, wrapperStructHash);

        // We use assembly for the keccak256 hashing due to inefficient impl warning by foundry https://getfoundry.sh/forge/linting/#asm-keccak256
        // solhint-disable-next-line no-inline-assembly
        assembly ("memory-safe") {
            wrapperOrderDigest := keccak256(add(message, 32), 66)
            // The difference between the wrapper and settlement order digests is only the domainSeparator and structHash.
            // So we can get both hashes pretty efficiently through assembly by replacing it
            // 34 = 32 (length byte) + 2 ("\x19\x01")
            mstore(add(message, 34), settlementDomainSeparator)
            // 66 = 2 ("\x19\x01") + 32 (domain separator) + 32 (struct hash)
            mstore(add(message, 66), settlementStructHash)
            settlementOrderDigest := keccak256(add(message, 32), 66)
        }
    }

    /// @dev Derives the transient-storage slot that carries the pending order's verified wrapper digest from
    ///      `_wrap` to `isValidSignature`, keyed by `settlementOrderDigest` and the order owner GPv2 validates it
    ///      for, and namespaced so it never collides with transient slots a concrete wrapper might use.
    function _pendingSlot(bytes32 settlementOrderDigest, address settlementOrderOwner)
        private
        pure
        returns (bytes32 digestSlot)
    {
        // forge-lint: disable-next-line(asm-keccak256)
        digestSlot =
            keccak256(abi.encodePacked(_PENDING_WRAPPER_DIGEST_NS, settlementOrderDigest, settlementOrderOwner));
    }

    /// @notice Implements EIP-1271 `isValidSignature`, called by GPv2 during `settle` for the order this
    ///         wrapper verifies.
    /// @dev GPv2 passes no owner, so the owner is inferred from the caller: when GPv2 calls this wrapper
    ///      directly, the order owner is this wrapper; otherwise the caller is an account forwarding its own
    ///      `isValidSignature` here (see `_settlementOrderOwner`), and that account is the order owner.
    /// @param orderDigest The order digest as recognized by the settlement contract.
    /// @return magicValue `IERC1271.isValidSignature.selector` if `_wrap` committed the order for this owner
    function isValidSignature(
        bytes32 orderDigest,
        bytes calldata /* signatureData */
    )
        external
        view
        returns (bytes4 magicValue)
    {
        address settlementOrderOwner = msg.sender == address(SETTLEMENT) ? address(this) : msg.sender;
        bytes32 digestSlot = _pendingSlot(orderDigest, settlementOrderOwner);
        bytes32 wrapperOrderDigest;
        // solhint-disable-next-line no-inline-assembly
        assembly {
            wrapperOrderDigest := tload(digestSlot)
        }

        // A zero digest means `_wrap` did not commit this exact order for this owner in this transaction.
        require(wrapperOrderDigest != bytes32(0), UnknownOrder(orderDigest));

        return IERC1271.isValidSignature.selector;
    }
}

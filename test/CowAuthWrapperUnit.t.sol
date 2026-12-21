// SPDX-License-Identifier: MIT OR Apache-2.0
// solhint-disable one-contract-per-file
pragma solidity ^0.8;

import {Test} from "forge-std/Test.sol";
import {IERC1271} from "openzeppelin-contracts/contracts/interfaces/IERC1271.sol";
import {IERC165} from "openzeppelin-contracts/contracts/utils/introspection/IERC165.sol";
import {CowAuthLibrary, CowAuthWrapper, ICowAuthWrapper} from "src/CowAuthWrapper.sol";
import {ICowSettlement} from "src/CowWrapper.sol";
import {PreApprovedHashes} from "src/PreApprovedHashes.sol";
import {BasicAuthWrapper, WrapperParams} from "src/examples/BasicAuthWrapper.sol";
import {MockCowAuthentication, MockCowSettlement} from "test/mocks/MockCowProtocol.sol";

/// @notice Unit tests for the view surface and helpers that the `CowAuthWrapperTest` end-to-end tests don't
///         exercise: ERC-165 advertisement, the example wrapper's getters/validation, and the
///         `PreApprovedHashes` consume path (currently unused by the auth flow — see the wrapper docs).
contract CowAuthWrapperUnitTest is Test {
    BasicAuthWrapper internal wrapper;

    function setUp() public {
        MockCowAuthentication auth = new MockCowAuthentication();
        MockCowSettlement settlement = new MockCowSettlement(address(auth));
        wrapper = new BasicAuthWrapper(ICowSettlement(address(settlement)));
    }

    // -----------------------------------------------------------------------
    // Type hashes of a params struct that references another struct
    // -----------------------------------------------------------------------

    /// @notice A params struct referencing another struct, with the envelope built by
    ///         `CowAuthLibrary.wrapperAndAppDataTypeDef`: the type hashes must match forge's canonical
    ///         EIP-712 encoding. The definitions passed to forge are out of order on purpose: forge sorts them.
    function test_typeHashes_nestedParamsTypes() public {
        MockCowAuthentication auth = new MockCowAuthentication();
        NestedAuthWrapper w = new NestedAuthWrapper(ICowSettlement(address(new MockCowSettlement(address(auth)))));

        string memory outer = OUTER_STRUCT_DEF;
        string memory inner = INNER_STRUCT_DEF;
        // Written out rather than built with `CowAuthLibrary.wrapperAndAppDataTypeDef`, to check its output.
        // solhint-disable-next-line gas-small-strings
        string memory envelope = "WrapperAndAppData(bytes32 nestedAppData,Outer wrapperData)";

        assertEq(w.WRAPPER_PARAMS_TYPE_HASH(), vm.eip712HashType(string.concat(outer, inner)), "params type hash");
        assertEq(
            w.WRAPPER_AND_APP_DATA_TYPE_HASH(),
            vm.eip712HashType(string.concat(envelope, outer, inner)),
            "envelope type hash"
        );
        assertEq(
            w.ORDER_PLUS_WRAPPER_AND_APP_DATA_TYPE_HASH(),
            vm.eip712HashType(string.concat(CowAuthLibrary.AUTH_WRAPPER_ORDER_TYPE_STRING, envelope, outer, inner)),
            "order type hash"
        );
    }

    // -----------------------------------------------------------------------
    // ERC-165
    // -----------------------------------------------------------------------

    function test_supportsInterface_advertisesAuthWrapperInterfaces() public view {
        assertTrue(wrapper.supportsInterface(type(ICowAuthWrapper).interfaceId), "ICowAuthWrapper");
        assertTrue(wrapper.supportsInterface(type(IERC1271).interfaceId), "IERC1271");
        assertTrue(wrapper.supportsInterface(type(IERC165).interfaceId), "IERC165");
    }

    function test_supportsInterface_rejectsUnknownInterface() public view {
        assertFalse(wrapper.supportsInterface(0xffffffff), "unknown interface must be false");
    }

    // -----------------------------------------------------------------------
    // Example wrapper getters / validation
    // -----------------------------------------------------------------------

    function test_name() public view {
        assertEq(wrapper.name(), "Basic Auth Demo Wrapper");
    }

    function test_validateWrapperData_acceptsWellFormedData() public view {
        WrapperParams memory params = WrapperParams({target: address(0xABCD), amount: 1, label: "ok"});
        // nestedAppData(32) ‖ orderData(384) ‖ signature(65) ‖ abi.encode(params)
        bytes memory data = abi.encodePacked(
            bytes32("nested"),
            new bytes(CowAuthLibrary.ORDER_DATA_LENGTH),
            new bytes(CowAuthLibrary.SIGNATURE_LENGTH),
            abi.encode(params)
        );
        wrapper.validateWrapperData(data); // must not revert
    }

    function test_validateWrapperData_revertsWhenTooShort() public {
        bytes memory tooShort = new bytes(CowAuthLibrary.WRAPPER_PARAMS_OFFSET - 1);
        vm.expectRevert(abi.encodeWithSelector(CowAuthWrapper.InvalidWrapperData.selector, tooShort));
        wrapper.validateWrapperData(tooShort);
    }

    // -----------------------------------------------------------------------
    // PreApprovedHashes._consumePreApprovedHash (via harness)
    // -----------------------------------------------------------------------

    function test_consumePreApprovedHash_consumesApprovedHashOnce() public {
        PreApprovedHashesHarness h = new PreApprovedHashesHarness();
        bytes32 hash = keccak256("op");

        h.setPreApprovedHash(hash, true); // msg.sender == address(this) becomes the owner
        assertTrue(h.isHashPreApproved(address(this), hash));

        vm.expectEmit(true, true, false, false);
        emit PreApprovedHashes.PreApprovedHashConsumed(address(this), hash);
        h.consume(address(this), hash);

        assertFalse(h.isHashPreApproved(address(this), hash), "must be consumed");
    }

    function test_consumePreApprovedHash_revertsIfAlreadyConsumed() public {
        PreApprovedHashesHarness h = new PreApprovedHashesHarness();
        bytes32 hash = keccak256("op");

        h.setPreApprovedHash(hash, true);
        h.consume(address(this), hash);

        vm.expectRevert(abi.encodeWithSelector(PreApprovedHashes.AlreadyConsumed.selector, address(this), hash));
        h.consume(address(this), hash);
    }

    function test_consumePreApprovedHash_revertsIfNeverApproved() public {
        PreApprovedHashesHarness h = new PreApprovedHashesHarness();
        bytes32 hash = keccak256("never");

        vm.expectRevert(abi.encodeWithSelector(PreApprovedHashes.HashNotApproved.selector, address(this), hash));
        h.consume(address(this), hash);
    }
}

// solhint-disable gas-small-strings
string constant OUTER_STRUCT_DEF = "Outer(Inner inner,uint256 y)";
string constant INNER_STRUCT_DEF = "Inner(address x)";
// solhint-enable gas-small-strings
// Referenced definitions sorted by name: `Inner` < `Outer` < `WrapperAndAppData`.
bytes32 constant NESTED_PARAMS_TYPE_HASH = keccak256(abi.encodePacked(OUTER_STRUCT_DEF, INNER_STRUCT_DEF));

/// @dev The envelope definition built around `Outer`.
function nestedEnvelopeDef() pure returns (string memory) {
    return CowAuthLibrary.wrapperAndAppDataTypeDef("Outer");
}

/// @dev The envelope type hash: its definition followed by those of `Inner` and `Outer`.
function nestedEnvelopeTypeHash() pure returns (bytes32) {
    return keccak256(abi.encodePacked(nestedEnvelopeDef(), INNER_STRUCT_DEF, OUTER_STRUCT_DEF));
}

/// @dev The `Order` type hash: its definition followed by those of `Inner`, `Outer` and `WrapperAndAppData`.
function nestedOrderTypeHash() pure returns (bytes32) {
    return keccak256(
        abi.encodePacked(
            CowAuthLibrary.AUTH_WRAPPER_ORDER_TYPE_STRING, INNER_STRUCT_DEF, OUTER_STRUCT_DEF, nestedEnvelopeDef()
        )
    );
}

/// @dev An auth wrapper whose params struct `Outer` references another struct, `Inner`, to test how an
///      implementation prepares its type hashes. Only the type hashes are exercised.
contract NestedAuthWrapper is CowAuthWrapper {
    constructor(ICowSettlement settlement)
        CowAuthWrapper(
            "Nested", "1", nestedOrderTypeHash(), nestedEnvelopeTypeHash(), NESTED_PARAMS_TYPE_HASH, settlement
        )
    {} // solhint-disable-line no-empty-blocks

    function name() external pure returns (string memory) {
        return "Nested";
    }

    function validateWrapperData(bytes calldata) external pure override {} // solhint-disable-line no-empty-blocks

    function _authedWrap(bytes calldata settleData, bytes calldata, bytes calldata remaining) internal override {
        _next(settleData, remaining);
    }

    function _wrapperEncodeData(bytes calldata wrapperData) internal pure override returns (bytes memory) {
        return wrapperData;
    }

    function _authorizingOwner(bytes calldata, bytes calldata) internal pure override returns (address) {
        return address(0);
    }
}

/// @dev Exposes the internal `_consumePreApprovedHash` for direct testing.
contract PreApprovedHashesHarness is PreApprovedHashes {
    function consume(address owner, bytes32 hash) external {
        _consumePreApprovedHash(owner, hash);
    }
}

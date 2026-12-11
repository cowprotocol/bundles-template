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
    ICowSettlement internal settlement;

    function setUp() public {
        MockCowAuthentication auth = new MockCowAuthentication();
        settlement = ICowSettlement(address(new MockCowSettlement(address(auth))));
        wrapper = new BasicAuthWrapper(settlement);
    }

    // -----------------------------------------------------------------------
    // Constructor: params type definitions
    // -----------------------------------------------------------------------

    // solhint-disable gas-small-strings

    /// @notice A params struct referencing another struct: the type hashes must match forge's canonical
    ///         EIP-712 encoding. The definitions are passed out of order on purpose.
    function test_constructor_nestedParamsTypes() public {
        string[] memory defs = new string[](2);
        defs[0] = "Inner(address x)";
        defs[1] = "Outer(Inner inner,uint256 y)";
        ConfigurableAuthWrapper w = new ConfigurableAuthWrapper("Outer", defs, settlement);

        string memory envelope = "WrapperAndAppData(bytes32 nestedAppData,Outer wrapperData)";
        assertEq(
            w.WRAPPER_AND_APP_DATA_TYPE_HASH(),
            vm.eip712HashType(string.concat(envelope, "Outer(Inner inner,uint256 y)Inner(address x)")),
            "envelope type hash"
        );
        assertEq(
            w.ORDER_PLUS_WRAPPER_AND_APP_DATA_TYPE_HASH(),
            vm.eip712HashType(
                string.concat(
                    CowAuthLibrary.ORDER_TYPE_STRING, envelope, "Outer(Inner inner,uint256 y)Inner(address x)"
                )
            ),
            "order type hash"
        );
    }
    // solhint-enable gas-small-strings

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
        bytes memory data = abi.encodePacked(bytes32("nested"), new bytes(384), new bytes(65), abi.encode(params));
        wrapper.validateWrapperData(data); // must not revert
    }

    function test_validateWrapperData_revertsWhenTooShort() public {
        bytes memory tooShort = new bytes(480);
        vm.expectRevert(abi.encodeWithSelector(CowAuthWrapper.InvalidWrapperData.selector, tooShort));
        wrapper.validateWrapperData(tooShort); // < 32 + 384 + 65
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

/// @dev An auth wrapper whose params types are chosen at deployment, to test the constructor.
contract ConfigurableAuthWrapper is CowAuthWrapper {
    constructor(string memory paramsTypeName, string[] memory paramsTypeDefs, ICowSettlement settlement)
        CowAuthWrapper("Configurable", "1", paramsTypeName, paramsTypeDefs, settlement)
    {} // solhint-disable-line no-empty-blocks

    function name() external pure returns (string memory) {
        return "Configurable";
    }

    function validateWrapperData(bytes calldata) external pure override {} // solhint-disable-line no-empty-blocks

    function _authedWrap(bytes calldata settleData, bytes calldata, bytes calldata remaining) internal override {
        _next(settleData, remaining);
    }

    function _wrapperSigningData(bytes calldata wrapperData) internal pure override returns (bytes memory) {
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

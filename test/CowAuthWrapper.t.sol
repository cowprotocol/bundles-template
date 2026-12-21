// SPDX-License-Identifier: MIT OR Apache-2.0
// solhint-disable one-contract-per-file
pragma solidity ^0.8;

import {Test} from "forge-std/Test.sol";
import {IERC1271} from "openzeppelin-contracts/contracts/interfaces/IERC1271.sol";
import {CowAuthLibrary, CowAuthWrapper} from "src/CowAuthWrapper.sol";
import {CowWrapper, ICowAuthentication, ICowSettlement, ICowWrapper} from "src/CowWrapper.sol";
import {PreApprovedHashes} from "src/PreApprovedHashes.sol";
import {BasicAuthWrapper, WrapperParams} from "src/examples/BasicAuthWrapper.sol";
import {MockCowAuthentication} from "test/mocks/MockCowProtocol.sol";
import {ForwardingProxy, ProxyOwnedAuthWrapper} from "test/mocks/MockProxyOwnedAuthWrapper.sol";

// EIP-712 type hash of `WrapperParams`, written out independently of the wrapper under test.
// solhint-disable-next-line gas-small-strings
bytes32 constant WRAPPER_PARAMS_TYPE_HASH = keccak256("WrapperParams(address target,uint128 amount,string label)");

// ---------------------------------------------------------------------------
// Test helpers
// ---------------------------------------------------------------------------

// Stands in for the real settlement so we control the isValidSignature callback
// without needing real token balances or a mainnet fork.
contract MockSettlement is ICowSettlement {
    error WrongMagicValue(bytes4 magic);

    // Names must match the ICowSettlement getters they implement.
    // solhint-disable-next-line immutable-vars-naming
    ICowAuthentication public immutable authenticator;
    // solhint-disable-next-line immutable-vars-naming
    bytes32 public immutable domainSeparator;
    address public vaultRelayer = address(0);

    // Auto-generated getter matches ICowSettlement.filledAmount(bytes).
    mapping(bytes => uint256) public filledAmount;

    // Written by the test before each wrappedSettle call.
    address public erc1271Target;
    bytes32 public erc1271Digest;
    bytes public erc1271SigData;
    uint32 public erc1271ValidTo;
    // When set, `settle` also validates the same order digest for this second owner, as GPv2 would for a second
    // trade with identical order data but a different owner.
    address public secondErc1271Target;
    bool public settleWasCalled;
    // When true (default), `settle` records a fill for the order's uid so the wrapper's post-settle
    // `filledAmount` check passes. Set false to simulate a settlement that never fills the order.
    bool public fillOrder = true;

    constructor(ICowAuthentication auth, bytes32 domSep) {
        authenticator = auth;
        domainSeparator = domSep;
    }

    function setCallback(address target, bytes32 digest, bytes calldata sigData, uint32 validTo) external {
        erc1271Target = target;
        erc1271Digest = digest;
        erc1271SigData = sigData;
        erc1271ValidTo = validTo;
        settleWasCalled = false;
    }

    function setSecondTarget(address target) external {
        secondErc1271Target = target;
    }

    function setFillOrder(bool value) external {
        fillOrder = value;
    }

    function settle(
        address[] calldata,
        uint256[] calldata,
        ICowSettlement.Trade[] calldata,
        ICowSettlement.Interaction[][3] calldata
    ) external {
        // Mirrors what GPv2Settlement does for ERC-1271 orders.
        bytes4 magic = IERC1271(erc1271Target).isValidSignature(erc1271Digest, erc1271SigData);
        require(magic == IERC1271.isValidSignature.selector, WrongMagicValue(magic));
        if (secondErc1271Target != address(0)) {
            magic = IERC1271(secondErc1271Target).isValidSignature(erc1271Digest, erc1271SigData);
            require(magic == IERC1271.isValidSignature.selector, WrongMagicValue(magic));
        }
        settleWasCalled = true;

        // Simulate GPv2 recording the fill for this order's uid (orderDigest ‖ owner ‖ validTo), where the
        // owner is the EIP-1271 verifier (the wrapper). The wrapper reads this to confirm the order settled.
        if (fillOrder) {
            bytes memory orderUid = abi.encodePacked(erc1271Digest, erc1271Target, erc1271ValidTo);
            // solhint-disable-next-line gas-increment-by-one
            filledAmount[orderUid] += 1 ether;
        }
    }

    function setPreSignature(bytes calldata, bool) external {} // solhint-disable-line no-empty-blocks
}

// Writes and reads one transient slot. Helps for confirming tests are not vacuous.
contract TransientProbe {
    function set() external {
        // solhint-disable-next-line no-inline-assembly
        assembly {
            tstore(0, 1)
        }
    }

    function get() external view returns (uint256 value) {
        // solhint-disable-next-line no-inline-assembly
        assembly {
            value := tload(0)
        }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

contract CowAuthWrapperTest is Test {
    // Arbitrary stand-in for the settlement's EIP-712 domain separator.
    bytes32 internal constant SETTLEMENT_DOMAIN_SEPARATOR = keccak256("mock settlement domain separator");

    bytes32 internal constant KIND_SELL = keccak256("sell");
    bytes32 internal constant BALANCE_ERC20 = keccak256("erc20");

    MockSettlement internal mockSettlement;
    BasicAuthWrapper internal wrapper;

    // Test account that authorizes orders. It is used as `WrapperParams.target` — see
    // NOTE: OWNER EXTRACTION below.
    uint256 internal ownerKey;
    address internal owner;

    function setUp() public {
        ownerKey = uint256(keccak256("auth wrapper test owner"));
        owner = vm.addr(ownerKey);

        MockCowAuthentication auth = new MockCowAuthentication();
        mockSettlement = new MockSettlement(auth, SETTLEMENT_DOMAIN_SEPARATOR);
        wrapper = new BasicAuthWrapper(ICowSettlement(address(mockSettlement)));

        // Register the test contract as a solver so it can call wrappedSettle.
        auth.setSolver(address(this), true);
    }

    // -----------------------------------------------------------------------
    // Domain separator sanity checks
    // -----------------------------------------------------------------------

    function test_settlementDomainSeparator_matchesWrapper() public view {
        assertEq(
            wrapper.SETTLEMENT_DOMAIN_SEPARATOR(), mockSettlement.domainSeparator(), "settlement domain sep not cached"
        );
    }

    function test_wrapperDomainSeparator_derivedFromWrapperNameAndAddress() public view {
        // solhint-disable gas-small-strings
        bytes32 expected = keccak256(
            abi.encode(
                keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
                keccak256("Basic Auth Demo Wrapper"),
                keccak256("1"),
                block.chainid,
                address(wrapper)
            )
        );
        // solhint-enable gas-small-strings
        assertEq(wrapper.WRAPPER_DOMAIN_SEPARATOR(), expected, "wrapper domain sep mismatch");
    }

    /// @notice EIP-5267 exposes the implementation-chosen domain name and version.
    function test_eip712Domain_exposesWrapperNameAndVersion() public view {
        (, string memory name, string memory version, uint256 chainId, address verifyingContract,,) =
            wrapper.eip712Domain();
        assertEq(name, "Basic Auth Demo Wrapper", "domain name");
        assertEq(version, "1", "domain version");
        assertEq(chainId, block.chainid, "chain id");
        assertEq(verifyingContract, address(wrapper), "verifying contract");
    }

    /// @notice The type hashes must match the canonical EIP-712 encoding (referenced types sorted by name), as
    ///         computed independently by forge. The definitions are passed out of order on purpose.
    function test_typeHashes_matchCanonicalEip712() public view {
        // solhint-disable gas-small-strings
        string memory params = "WrapperParams(address target,uint128 amount,string label)";
        string memory envelope = "WrapperAndAppData(bytes32 nestedAppData,WrapperParams wrapperData)";
        // solhint-enable gas-small-strings
        assertEq(
            wrapper.ORDER_PLUS_WRAPPER_AND_APP_DATA_TYPE_HASH(),
            vm.eip712HashType(string.concat(CowAuthLibrary.AUTH_WRAPPER_ORDER_TYPE_STRING, params, envelope)),
            "order type hash"
        );
        assertEq(
            wrapper.WRAPPER_AND_APP_DATA_TYPE_HASH(),
            vm.eip712HashType(string.concat(envelope, params)),
            "envelope type hash"
        );
        assertEq(wrapper.WRAPPER_PARAMS_TYPE_HASH(), vm.eip712HashType(params), "params type hash");
    }

    /// @notice The digest a wallet computes for `eth_signTypedData_v4` on the full nested order must be the
    ///         wrapper order digest the contract verifies.
    function test_wrapperOrderDigest_matchesWalletTypedData() public view {
        WrapperParams memory params = WrapperParams({target: owner, amount: 42_000e18, label: "my-wrapper-label"});
        bytes32 nestedAppData = keccak256("wallet-app-data");
        (, bytes32 orderAppData) = _appDataHashes(nestedAppData, params);
        uint32 validTo = 1_700_000_000;
        bytes memory orderData =
            _buildEncodeData(owner, address(0xBEEF), address(0xCAFE), 1 ether, 2000e6, validTo, orderAppData, 0);
        bytes32 expected = _orderDigest(
            wrapper.WRAPPER_DOMAIN_SEPARATOR(), wrapper.ORDER_PLUS_WRAPPER_AND_APP_DATA_TYPE_HASH(), orderData
        );

        assertEq(vm.eip712HashTypedData(_walletTypedDataJson(nestedAppData, params, validTo)), expected);
    }

    /// @notice The on-chain `computeOrderAppData` getter (used by the orderbook to validate a wrapper
    ///         order's orderAppData) must return exactly the envelope hash the order commits to.
    function test_computeOrderAppData_matchesEnvelope() public view {
        string memory nestedAppData = "test-app-data";
        WrapperParams memory params = WrapperParams({target: owner, amount: 42_000e18, label: "test-label"});
        (, bytes32 orderAppData) = _appDataHashes(keccak256(bytes(nestedAppData)), params);

        assertEq(
            wrapper.computeOrderAppData(nestedAppData, abi.encode(params)),
            orderAppData,
            "getter must match envelope hash"
        );
    }

    // -----------------------------------------------------------------------
    // End-to-end: pre-approved hash path
    // -----------------------------------------------------------------------

    // NOTE: OWNER EXTRACTION
    // BasicAuthWrapper._authorizingOwner returns `WrapperParams.target`. The tests set target = owner so that
    // the pre-approved hash check and ECDSA recovery operate on the correct account.
    //
    // NOTE: PRE-APPROVED vs ECDSA BRANCH SELECTION
    // The owner authorization is now verified in `_wrap` (not `isValidSignature`), reading the 65-byte
    // signature carried in wrapperData at `[416:481]`. `_commitOrder` dispatches on signature[64] — the v
    // byte of the [r 32][s 32][v 1] sig. v == 0 → pre-approved path; v ∈ {27,28} → ECDSA path.
    // The pre-approved test embeds 65 zero bytes for the sig region (v = 0).
    // The ECDSA test embeds a real vm.sign output packed as [r][s][v].
    // The EIP-1271 signatureData GPv2 forwards to `isValidSignature` is unused, so the mock is primed with
    // an empty sig payload.

    /// @dev Empty settle calldata; the mock drives the isValidSignature callback via `setCallback`.
    function _emptySettleData() internal pure returns (bytes memory) {
        return abi.encodeCall(
            ICowSettlement.settle,
            (new address[](0), new uint256[](0), new ICowSettlement.Trade[](0), _emptyInteractions())
        );
    }

    function test_preApprovedHash_endToEnd() public {
        // target == owner so BasicAuthWrapper._authorizingOwner resolves to our account.
        WrapperParams memory params = WrapperParams({target: owner, amount: 42_000e18, label: "my-wrapper-label"});
        bytes32 nestedAppData = keccak256("pre-approved-app-data");
        (, bytes32 orderAppData) = _appDataHashes(nestedAppData, params);

        uint32 validTo = uint32(block.timestamp + 1 hours);
        bytes memory orderData =
            _buildEncodeData(owner, address(0xBEEF), address(0xCAFE), 1 ether, 2000e6, validTo, orderAppData, 0);
        assertEq(orderData.length, CowAuthLibrary.ORDER_DATA_LENGTH);

        bytes32 settlementOrderDigest =
            _orderDigest(wrapper.SETTLEMENT_DOMAIN_SEPARATOR(), CowAuthLibrary.SETTLEMENT_ORDER_TYPE_HASH, orderData);
        bytes32 wrapperOrderDigest = _orderDigest(
            wrapper.WRAPPER_DOMAIN_SEPARATOR(), wrapper.ORDER_PLUS_WRAPPER_AND_APP_DATA_TYPE_HASH(), orderData
        );

        vm.prank(owner);
        wrapper.setPreApprovedHash(wrapperOrderDigest, true);
        assertTrue(wrapper.isHashPreApproved(owner, wrapperOrderDigest));

        // The order data AND the 65-byte sig region (v = 0 → pre-approved branch) now travel in wrapperData;
        // the EIP-1271 signatureData GPv2 forwards is unused.
        mockSettlement.setCallback(address(wrapper), settlementOrderDigest, hex"", validTo);

        bytes4 result = wrapper.wrappedSettle(
            _emptySettleData(),
            _chained(_buildWrapperData(nestedAppData, orderData, new bytes(CowAuthLibrary.SIGNATURE_LENGTH), params))
        );

        assertEq(result, ICowWrapper.wrappedSettle.selector);
        assertTrue(mockSettlement.settleWasCalled());
    }

    // -----------------------------------------------------------------------
    // End-to-end: ECDSA signature path
    // -----------------------------------------------------------------------

    function test_ecdsaSignature_endToEnd() public {
        WrapperParams memory params = WrapperParams({target: owner, amount: 42_000e18, label: "my-wrapper-label"});
        bytes32 nestedAppData = keccak256("ecdsa-app-data");
        uint32 validTo = uint32(block.timestamp + 1 hours);

        bytes memory orderData;
        {
            (, bytes32 orderAppData) = _appDataHashes(nestedAppData, params);
            orderData =
                _buildEncodeData(owner, address(0xBEEF), address(0xCAFE), 1 ether, 2000e6, validTo, orderAppData, 0);
        }

        // Owner signs the wrapper-domain digest. OZ ECDSA.recoverCalldata reads the sig as [r][s][v]. The
        // signature is carried in wrapperData and verified in `_wrap`. Scoped so the signing locals are freed.
        bytes memory wrapperData;
        {
            bytes32 wrapperOrderDigest = _orderDigest(
                wrapper.WRAPPER_DOMAIN_SEPARATOR(), wrapper.ORDER_PLUS_WRAPPER_AND_APP_DATA_TYPE_HASH(), orderData
            );
            (uint8 v, bytes32 r, bytes32 s) = vm.sign(ownerKey, wrapperOrderDigest);
            assertNotEq(v, 0, "v should be 27 or 28"); // v != 0 → ECDSA branch, not pre-approved
            assertFalse(wrapper.isHashPreApproved(owner, wrapperOrderDigest), "should not be pre-approved");
            wrapperData = _buildWrapperData(nestedAppData, orderData, abi.encodePacked(r, s, v), params);
        }

        mockSettlement.setCallback(
            address(wrapper),
            _orderDigest(wrapper.SETTLEMENT_DOMAIN_SEPARATOR(), CowAuthLibrary.SETTLEMENT_ORDER_TYPE_HASH, orderData),
            hex"",
            validTo
        );

        bytes4 result = wrapper.wrappedSettle(_emptySettleData(), _chained(wrapperData));

        assertEq(result, ICowWrapper.wrappedSettle.selector);
        assertTrue(mockSettlement.settleWasCalled());
    }

    // -----------------------------------------------------------------------
    // Reverts: order validation in _wrap / isValidSignature
    // -----------------------------------------------------------------------

    /// @dev Builds a fully valid ECDSA-signed order and primes the mock's callback. Returns the pieces the
    ///      revert tests need so each can perturb exactly one thing.
    function _buildValidEcdsaOrder()
        internal
        returns (bytes memory settleData, bytes memory wrapperData, bytes32 settlementOrderDigest, uint32 validTo)
    {
        (wrapperData, settlementOrderDigest,, validTo) = _signedWrapperData("revert");
        // The owner's signature travels in wrapperData; the EIP-1271 signatureData is unused.
        mockSettlement.setCallback(address(wrapper), settlementOrderDigest, hex"", validTo);
        settleData = _emptySettleData();
    }

    function _chained(bytes memory wrapperData) internal pure returns (bytes memory) {
        return abi.encodePacked(uint16(wrapperData.length), wrapperData);
    }

    /// @dev Builds a valid order for `params` and returns the pieces needed to assemble wrapperData
    ///      with an arbitrary signature.
    function _prepareOrder(bytes32 nestedAppData, WrapperParams memory params)
        internal
        view
        returns (bytes memory orderData, bytes32 settlementOrderDigest, bytes32 wrapperOrderDigest, uint32 validTo)
    {
        validTo = uint32(block.timestamp + 1 hours);
        (, bytes32 orderAppData) = _appDataHashes(nestedAppData, params);
        orderData = _buildEncodeData(owner, address(0xBEEF), address(0xCAFE), 1 ether, 2000e6, validTo, orderAppData, 0);
        settlementOrderDigest =
            _orderDigest(wrapper.SETTLEMENT_DOMAIN_SEPARATOR(), CowAuthLibrary.SETTLEMENT_ORDER_TYPE_HASH, orderData);
        wrapperOrderDigest = _orderDigest(
            wrapper.WRAPPER_DOMAIN_SEPARATOR(), wrapper.ORDER_PLUS_WRAPPER_AND_APP_DATA_TYPE_HASH(), orderData
        );
    }

    /// @dev Reverts unless transient storage survives between this test's top-level calls.
    function _assertNotIsolated() internal {
        TransientProbe probe = new TransientProbe();
        probe.set();
        assertEq(probe.get(), 1, "test must run with isolate = false");
    }

    /// @dev Owner ECDSA-signs a fresh order whose params and app data are derived from `label`.
    function _signedWrapperData(string memory label)
        internal
        view
        returns (bytes memory wrapperData, bytes32 settlementOrderDigest, bytes32 wrapperOrderDigest, uint32 validTo)
    {
        WrapperParams memory params = WrapperParams({target: owner, amount: 1, label: label});
        bytes32 nestedAppData = keccak256(bytes(label));
        bytes memory orderData;
        (orderData, settlementOrderDigest, wrapperOrderDigest, validTo) = _prepareOrder(nestedAppData, params);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(ownerKey, wrapperOrderDigest);
        wrapperData = _buildWrapperData(nestedAppData, orderData, abi.encodePacked(r, s, v), params);
    }

    /// @dev An order whose ECDSA signature (carried in wrapperData) recovers to someone other than the owner
    ///      is rejected in `_wrap`, before settlement runs.
    function test_wrappedSettle_revertsOnWrongEcdsaSigner() public {
        WrapperParams memory params = WrapperParams({target: owner, amount: 1, label: "x"});
        bytes32 nestedAppData = keccak256("wrong-signer");
        (bytes memory orderData, bytes32 sDigest, bytes32 wDigest, uint32 validTo) =
            _prepareOrder(nestedAppData, params);

        (uint8 v, bytes32 r, bytes32 s) = vm.sign(uint256(keccak256("not-owner")), wDigest);
        mockSettlement.setCallback(address(wrapper), sDigest, hex"", validTo);
        bytes memory wrapperData = _buildWrapperData(nestedAppData, orderData, abi.encodePacked(r, s, v), params);

        vm.expectPartialRevert(CowAuthWrapper.Unauthorized.selector);
        wrapper.wrappedSettle(_emptySettleData(), _chained(wrapperData));
    }

    /// @dev An owner can revoke an order they signed by marking its wrapper digest as consumed.
    function test_wrappedSettle_revertsIfSignedOrderRevoked() public {
        (bytes memory wrapperData, bytes32 sDigest, bytes32 wDigest, uint32 validTo) = _signedWrapperData("revoked");
        mockSettlement.setCallback(address(wrapper), sDigest, hex"", validTo);

        vm.prank(owner);
        wrapper.setPreApprovedHash(wDigest, false);

        vm.expectRevert(abi.encodeWithSelector(PreApprovedHashes.AlreadyConsumed.selector, owner, wDigest));
        wrapper.wrappedSettle(_emptySettleData(), _chained(wrapperData));
    }

    /// @dev An order taking the pre-approved path (v = 0) whose hash was never approved is rejected in `_wrap`.
    function test_wrappedSettle_revertsIfPreApprovalMissing() public {
        WrapperParams memory params = WrapperParams({target: owner, amount: 1, label: "x"});
        bytes32 nestedAppData = keccak256("no-preapproval");
        (bytes memory orderData, bytes32 sDigest,, uint32 validTo) = _prepareOrder(nestedAppData, params);

        mockSettlement.setCallback(address(wrapper), sDigest, hex"", validTo);
        // v = 0 → pre-approved branch, but the digest was never approved.
        bytes memory wrapperData =
            _buildWrapperData(nestedAppData, orderData, new bytes(CowAuthLibrary.SIGNATURE_LENGTH), params);

        vm.expectPartialRevert(CowAuthWrapper.Unauthorized.selector);
        wrapper.wrappedSettle(_emptySettleData(), _chained(wrapperData));
    }

    /// @dev If the settlement returns without filling the order, the post-settle check must revert so a
    ///      solver cannot benefit from `_authedWrap`'s side effects without the order actually settling.
    function test_wrappedSettle_revertsIfOrderNotFilled() public {
        (bytes memory settleData, bytes memory wrapperData, bytes32 digest,) = _buildValidEcdsaOrder();
        mockSettlement.setFillOrder(false); // settle runs isValidSignature but records no fill

        vm.expectRevert(abi.encodeWithSelector(CowAuthWrapper.OrderNotFilled.selector, digest));
        wrapper.wrappedSettle(settleData, _chained(wrapperData));
    }

    /// @dev The order's on-chain appData must match the WrapperAndAppData envelope derived from the params.
    function test_wrappedSettle_revertsOnAppDataMismatch() public {
        (bytes memory settleData, bytes memory wrapperData,,) = _buildValidEcdsaOrder();
        // Corrupt the nestedAppData (first 32 bytes) so the recomputed envelope no longer matches the
        // orderAppData baked into the embedded orderData.
        wrapperData[0] = bytes1(uint8(wrapperData[0]) ^ 0x01);

        vm.expectPartialRevert(CowAuthWrapper.OrderAppDataMismatch.selector);
        wrapper.wrappedSettle(settleData, _chained(wrapperData));
    }

    /// @dev wrapperData shorter than `nestedAppData(32) ‖ orderData(384) ‖ signature(65)` is rejected up front.
    function test_wrappedSettle_revertsOnShortWrapperData() public {
        bytes memory settleData = abi.encodeCall(
            ICowSettlement.settle,
            (new address[](0), new uint256[](0), new ICowSettlement.Trade[](0), _emptyInteractions())
        );
        bytes memory tooShort = new bytes(100); // < CowAuthLibrary.WRAPPER_PARAMS_OFFSET

        vm.expectPartialRevert(CowAuthWrapper.InvalidWrapperData.selector);
        wrapper.wrappedSettle(settleData, _chained(tooShort));
    }

    /// @dev isValidSignature must reject a digest that `_wrap` never committed in this transaction. The
    ///      signatureData argument is unused (authorization is verified in `_wrap`), so it is passed empty.
    function test_isValidSignature_revertsForUncommittedOrder() public {
        bytes32 unknownDigest = keccak256("never committed");
        vm.expectRevert(abi.encodeWithSelector(CowAuthWrapper.UnknownOrder.selector, unknownDigest));
        wrapper.isValidSignature(unknownDigest, hex"");
    }

    /// @dev Once `wrappedSettle` returns, the authorization for isValidSignature should be cleared
    /// forge-config: default.isolate = false
    function test_isValidSignature_rejectsAfterWrapCompletes() public {
        _assertNotIsolated();
        (bytes memory settleData, bytes memory wrapperData, bytes32 digest,) = _buildValidEcdsaOrder();

        wrapper.wrappedSettle(settleData, _chained(wrapperData));
        assertTrue(mockSettlement.settleWasCalled());

        vm.prank(address(mockSettlement));
        vm.expectRevert(abi.encodeWithSelector(CowAuthWrapper.UnknownOrder.selector, digest));
        wrapper.isValidSignature(digest, hex"");
    }

    /// @dev A wrapped settlement containing the same order should be possible.
    /// forge-config: default.isolate = false
    function test_wrappedSettle_sameOrderInTwoSettlementsInOneTx() public {
        _assertNotIsolated();
        (bytes memory settleData, bytes memory wrapperData, bytes32 digest, uint32 validTo) = _buildValidEcdsaOrder();

        wrapper.wrappedSettle(settleData, _chained(wrapperData));
        wrapper.wrappedSettle(settleData, _chained(wrapperData));

        bytes memory orderUid = abi.encodePacked(digest, address(wrapper), validTo);
        assertEq(mockSettlement.filledAmount(orderUid), 2 ether, "both settlements filled");
    }

    /// @dev Wrapping with the same order twice within one chain is rejected
    function test_wrappedSettle_revertsOnDoubleWrapInSameChain() public {
        (bytes memory settleData, bytes memory wrapperData, bytes32 digest,) = _buildValidEcdsaOrder();
        // The wrapper calls itself as the next wrapper in the chain, so it must be a registered solver.
        MockCowAuthentication(address(mockSettlement.authenticator())).setSolver(address(wrapper), true);

        bytes memory chain = abi.encodePacked(_chained(wrapperData), address(wrapper), _chained(wrapperData));

        vm.expectRevert(abi.encodeWithSelector(CowAuthWrapper.UnexpectedDoubleWrap.selector, digest));
        wrapper.wrappedSettle(settleData, chain);
    }

    /// @dev Two different orders through the same wrapper should work as normal
    function test_wrappedSettle_twoDifferentOrdersInSameChain() public {
        MockCowAuthentication(address(mockSettlement.authenticator())).setSolver(address(wrapper), true);

        (bytes memory wd1, bytes32 sDigest1,, uint32 validTo) = _signedWrapperData("chain-first");
        (bytes memory wd2, bytes32 sDigest2,,) = _signedWrapperData("chain-second");
        assertNotEq(sDigest1, sDigest2, "orders must differ");

        // The mock validates and fills only order 1 (the inner wrap), which passes. The outer wrap of order 2
        // then gets past the double-wrap check and fails only on its own fill check.
        mockSettlement.setCallback(address(wrapper), sDigest1, hex"", validTo);
        bytes memory chain = abi.encodePacked(_chained(wd2), address(wrapper), _chained(wd1));

        vm.expectRevert(abi.encodeWithSelector(CowAuthWrapper.OrderNotFilled.selector, sDigest2));
        wrapper.wrappedSettle(_emptySettleData(), chain);
    }

    // -----------------------------------------------------------------------
    // Order owner binding: the settlement order digest doesn't include the owner
    // -----------------------------------------------------------------------

    /// @dev Builds an order for `params` with every field fixed, pre-approves it as `owner`, and returns the
    ///      wrapper data plus the settlement order digest. Two owners settling this order share the digest.
    function _preApprovedOrder(CowAuthWrapper authWrapper, WrapperParams memory params, uint32 validTo)
        internal
        returns (bytes memory wrapperData, bytes32 settlementOrderDigest)
    {
        bytes32 nestedAppData = keccak256("owner-binding-app-data");
        bytes32 orderAppData = keccak256(
            abi.encodePacked(
                authWrapper.WRAPPER_AND_APP_DATA_TYPE_HASH(),
                nestedAppData,
                keccak256(
                    abi.encode(WRAPPER_PARAMS_TYPE_HASH, params.target, params.amount, keccak256(bytes(params.label)))
                )
            )
        );
        bytes memory orderData =
            _buildEncodeData(owner, address(0xBEEF), address(0xCAFE), 1 ether, 2000e6, validTo, orderAppData, 0);
        settlementOrderDigest = _orderDigest(
            authWrapper.SETTLEMENT_DOMAIN_SEPARATOR(), CowAuthLibrary.SETTLEMENT_ORDER_TYPE_HASH, orderData
        );
        bytes32 wrapperOrderDigest = _orderDigest(
            authWrapper.WRAPPER_DOMAIN_SEPARATOR(), authWrapper.ORDER_PLUS_WRAPPER_AND_APP_DATA_TYPE_HASH(), orderData
        );
        vm.prank(owner);
        authWrapper.setPreApprovedHash(wrapperOrderDigest, true);
        wrapperData = _buildWrapperData(nestedAppData, orderData, new bytes(65), params);
    }

    /// @dev Deploys a `ProxyOwnedAuthWrapper` on the mock settlement where `owner` and a second user each own a
    ///      `ForwardingProxy`.
    function _proxyOwnedSetup()
        internal
        returns (ProxyOwnedAuthWrapper proxyWrapper, ForwardingProxy ownerProxy, ForwardingProxy otherProxy)
    {
        proxyWrapper = new ProxyOwnedAuthWrapper(ICowSettlement(address(mockSettlement)));
        ownerProxy = new ForwardingProxy(IERC1271(address(proxyWrapper)));
        otherProxy = new ForwardingProxy(IERC1271(address(proxyWrapper)));
        proxyWrapper.setProxy(owner, address(ownerProxy));
        proxyWrapper.setProxy(makeAddr("other user"), address(otherProxy));
    }

    /// @dev An order committed for one user's proxy validates when GPv2 calls through that proxy.
    function test_isValidSignature_acceptsCommittedOrderThroughOwnerProxy() public {
        (ProxyOwnedAuthWrapper proxyWrapper, ForwardingProxy ownerProxy,) = _proxyOwnedSetup();
        WrapperParams memory params = WrapperParams({target: owner, amount: 1, label: "proxy"});
        uint32 validTo = uint32(block.timestamp + 1 hours);
        (bytes memory wrapperData, bytes32 settlementOrderDigest) = _preApprovedOrder(proxyWrapper, params, validTo);

        mockSettlement.setCallback(address(ownerProxy), settlementOrderDigest, hex"", validTo);
        proxyWrapper.wrappedSettle(_emptySettleData(), _chained(wrapperData));

        assertTrue(mockSettlement.settleWasCalled());
    }

    /// @dev While an order is committed for one user's proxy, an identical order owned by another proxy that
    ///      forwards to the same wrapper has the same settlement digest, and must still be rejected.
    function test_isValidSignature_rejectsSameDigestForOtherProxy() public {
        (ProxyOwnedAuthWrapper proxyWrapper, ForwardingProxy ownerProxy, ForwardingProxy otherProxy) =
            _proxyOwnedSetup();
        WrapperParams memory params = WrapperParams({target: owner, amount: 1, label: "proxy"});
        uint32 validTo = uint32(block.timestamp + 1 hours);
        (bytes memory wrapperData, bytes32 settlementOrderDigest) = _preApprovedOrder(proxyWrapper, params, validTo);

        mockSettlement.setCallback(address(ownerProxy), settlementOrderDigest, hex"", validTo);
        mockSettlement.setSecondTarget(address(otherProxy));

        vm.expectRevert(abi.encodeWithSelector(CowAuthWrapper.UnknownOrder.selector, settlementOrderDigest));
        proxyWrapper.wrappedSettle(_emptySettleData(), _chained(wrapperData));
    }

    /// @dev When the wrapper itself owns the order, a forwarder calling `isValidSignature` for the same digest
    ///      is a different owner, and must be rejected.
    function test_isValidSignature_rejectsSameDigestForForwarderOfWrapperOwnedOrder() public {
        ForwardingProxy forwarder = new ForwardingProxy(IERC1271(address(wrapper)));
        WrapperParams memory params = WrapperParams({target: owner, amount: 1, label: "direct"});
        uint32 validTo = uint32(block.timestamp + 1 hours);
        (bytes memory wrapperData, bytes32 settlementOrderDigest) = _preApprovedOrder(wrapper, params, validTo);

        mockSettlement.setCallback(address(wrapper), settlementOrderDigest, hex"", validTo);
        mockSettlement.setSecondTarget(address(forwarder));

        vm.expectRevert(abi.encodeWithSelector(CowAuthWrapper.UnknownOrder.selector, settlementOrderDigest));
        wrapper.wrappedSettle(_emptySettleData(), _chained(wrapperData));
    }

    // -----------------------------------------------------------------------
    // Pre-approved hash: replay protection
    // -----------------------------------------------------------------------

    function test_preApprovedHash_cannotBeConsumedTwice() public {
        bytes32 digest = keccak256("some digest");

        vm.prank(owner);
        wrapper.setPreApprovedHash(digest, true);

        vm.prank(owner);
        wrapper.setPreApprovedHash(digest, false); // sets to CONSUMED

        vm.prank(owner);
        vm.expectRevert();
        wrapper.setPreApprovedHash(digest, true); // must revert: already consumed
    }

    // -----------------------------------------------------------------------
    // Reverts: not a solver
    // -----------------------------------------------------------------------

    function test_wrappedSettle_revertsIfCallerNotSolver() public {
        address nonSolver = makeAddr("nonSolver");
        vm.prank(nonSolver);
        vm.expectRevert(abi.encodeWithSelector(CowWrapper.NotASolver.selector, nonSolver));
        wrapper.wrappedSettle("", "");
    }

    // -----------------------------------------------------------------------
    // Helpers
    // -----------------------------------------------------------------------

    /// @notice Derives the two commitment hashes for a set of WrapperParams.
    ///
    /// The on-chain wrapperData layout consumed by `_wrap` is now:
    ///   [0:32]     nestedAppData
    ///   [32:416]   order orderData (the 12-field CoW order the user signed)
    ///   [416:481]  owner signature `[r ‖ s ‖ v]` over the wrapper order digest (v = 0 → pre-approved path)
    ///   [481:]     abi.encode(WrapperParams)   (raw ABI encoding, label string intact)
    ///
    /// Because the order orderData sits between nestedAppData and the params, and itself depends on the
    /// orderAppData derived here, the full wrapperData is assembled by the caller (via `_buildWrapperData`)
    /// once the orderData and signature are known.
    function _appDataHashes(bytes32 nestedAppData, WrapperParams memory params)
        internal
        view
        returns (bytes32 wrapperParamsHash, bytes32 orderAppData)
    {
        // wrapperParamsHash == hashStruct(WrapperParams): the dynamic `label` is replaced by its hash and
        // the struct type hash is prefixed. Mirrors CowAuthWrapper._computeOrderAppData.
        wrapperParamsHash = keccak256(
            abi.encode(WRAPPER_PARAMS_TYPE_HASH, params.target, params.amount, keccak256(bytes(params.label)))
        );

        // orderAppData = hashStruct(WrapperAndAppData) — proper EIP-712 with type hash prefix.
        orderAppData =
            keccak256(abi.encodePacked(wrapper.WRAPPER_AND_APP_DATA_TYPE_HASH(), nestedAppData, wrapperParamsHash));
    }

    /// @notice Assembles the on-chain wrapperData:
    ///         `nestedAppData ‖ orderData ‖ signature(65) ‖ abi.encode(params)`.
    function _buildWrapperData(
        bytes32 nestedAppData,
        bytes memory orderData,
        bytes memory signature,
        WrapperParams memory params
    ) internal pure returns (bytes memory wrapperData) {
        wrapperData = abi.encodePacked(nestedAppData, orderData, signature, abi.encode(params));
    }

    function _buildEncodeData(
        address sellToken,
        address buyToken,
        address receiver,
        uint256 sellAmount,
        uint256 buyAmount,
        uint32 validTo,
        bytes32 orderAppData,
        uint256 feeAmount
    ) internal pure returns (bytes memory) {
        return abi.encode(
            sellToken,
            buyToken,
            receiver,
            sellAmount,
            buyAmount,
            validTo,
            orderAppData,
            feeAmount,
            KIND_SELL,
            false,
            BALANCE_ERC20,
            BALANCE_ERC20
        );
    }

    function _orderDigest(bytes32 domainSeparator, bytes32 typeHash, bytes memory orderData)
        internal
        pure
        returns (bytes32)
    {
        bytes32 structHash = keccak256(abi.encodePacked(typeHash, orderData));
        return keccak256(abi.encodePacked("\x19\x01", domainSeparator, structHash));
    }

    /// @dev The `eth_signTypedData_v4` payload a wallet would sign for an order built by `_buildEncodeData`.
    function _walletTypedDataJson(bytes32 nestedAppData, WrapperParams memory params, uint32 validTo)
        internal
        view
        returns (string memory)
    {
        // solhint-disable gas-small-strings, quotes
        string memory types = string.concat(
            '{"EIP712Domain":[{"name":"name","type":"string"},{"name":"version","type":"string"},',
            '{"name":"chainId","type":"uint256"},{"name":"verifyingContract","type":"address"}],',
            '"Order":[{"name":"sellToken","type":"address"},{"name":"buyToken","type":"address"},',
            '{"name":"receiver","type":"address"},{"name":"sellAmount","type":"uint256"},',
            '{"name":"buyAmount","type":"uint256"},{"name":"validTo","type":"uint32"},',
            '{"name":"wrapperAndAppData","type":"WrapperAndAppData"},{"name":"feeAmount","type":"uint256"},',
            '{"name":"kind","type":"string"},{"name":"partiallyFillable","type":"bool"},',
            '{"name":"sellTokenBalance","type":"string"},{"name":"buyTokenBalance","type":"string"}],',
            '"WrapperAndAppData":[{"name":"nestedAppData","type":"bytes32"},',
            '{"name":"wrapperData","type":"WrapperParams"}],',
            '"WrapperParams":[{"name":"target","type":"address"},{"name":"amount","type":"uint128"},',
            '{"name":"label","type":"string"}]}'
        );
        string memory domain = string.concat(
            '{"name":"Basic Auth Demo Wrapper","version":"1","chainId":',
            vm.toString(block.chainid),
            ',"verifyingContract":"',
            vm.toString(address(wrapper)),
            '"}'
        );
        string memory message = string.concat(
            '{"sellToken":"',
            vm.toString(owner),
            '","buyToken":"',
            vm.toString(address(0xBEEF)),
            '","receiver":"',
            vm.toString(address(0xCAFE)),
            '","sellAmount":"1000000000000000000","buyAmount":"2000000000","validTo":',
            vm.toString(validTo),
            ',"wrapperAndAppData":{"nestedAppData":"',
            vm.toString(nestedAppData),
            '","wrapperData":{"target":"',
            vm.toString(params.target),
            '","amount":"',
            vm.toString(params.amount),
            '","label":"',
            params.label,
            '"}},"feeAmount":"0","kind":"sell","partiallyFillable":false,',
            '"sellTokenBalance":"erc20","buyTokenBalance":"erc20"}'
        );
        return
            string.concat('{"types":', types, ',"primaryType":"Order","domain":', domain, ',"message":', message, "}");
        // solhint-enable gas-small-strings, quotes
    }

    function _emptyInteractions() internal pure returns (ICowSettlement.Interaction[][3] memory) {} // solhint-disable-line no-empty-blocks
}

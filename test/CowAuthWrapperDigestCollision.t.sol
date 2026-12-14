// SPDX-License-Identifier: MIT OR Apache-2.0
// solhint-disable one-contract-per-file
pragma solidity ^0.8;

import {Test} from "forge-std/Test.sol";
import {IERC1271} from "openzeppelin-contracts/contracts/interfaces/IERC1271.sol";
import {ERC20Mock} from "openzeppelin-contracts/contracts/mocks/token/ERC20Mock.sol";
import {CowAuthLibrary, CowAuthWrapper} from "src/CowAuthWrapper.sol";
import {ICowSettlement} from "src/CowWrapper.sol";
import {WrapperParams} from "src/examples/BasicAuthWrapper.sol";
import {MockCowAuthentication} from "test/mocks/MockCowProtocol.sol";
import {MockGPv2Settlement} from "test/mocks/MockGPv2Settlement.sol";
import {ForwardingProxy, ProxyOwnedAuthWrapper} from "test/mocks/MockProxyOwnedAuthWrapper.sol";

// EIP-712 type hash of `WrapperParams`, written out independently of the wrapper under test.
// solhint-disable-next-line gas-small-strings
bytes32 constant WRAPPER_PARAMS_TYPE_HASH = keccak256("WrapperParams(address target,uint128 amount,string label)");

/// @notice Regression test for a settlement order digest collision. The digest doesn't include the
///         order owner, so if the commitment `_wrap` stores for `isValidSignature` were keyed by the digest only,
///         then while one user's order is committed, the GPv2 settlement would also fill an identical order
///         from any other account that delegates `isValidSignature` to the same wrapper, although that account's
///         user never signed it. The commitment is keyed by the order owner too, so the settlement reverts.
/// @dev Runs against `MockGPv2Settlement`, which validates and settles EIP-1271 trades the way GPv2 does.
contract CowAuthWrapperDigestCollisionTest is Test {
    // Arbitrary stand-in for the settlement's EIP-712 domain separator.
    // solhint-disable-next-line gas-small-strings
    bytes32 internal constant SETTLEMENT_DOMAIN_SEPARATOR = keccak256("mock GPv2 settlement domain separator");

    bytes32 internal constant KIND_SELL = keccak256("sell");
    bytes32 internal constant BALANCE_ERC20 = keccak256("erc20");
    // GPv2 trade flags: sell order, fill-or-kill, ERC-20 balances, EIP-1271 signing scheme (`0b10 << 5`).
    uint256 internal constant EIP1271_SELL_ORDER_FLAGS = 2 << 5;

    uint256 internal constant SELL_AMOUNT = 1 ether;
    uint256 internal constant BUY_AMOUNT = 2000e6;

    MockGPv2Settlement internal settlement;
    ERC20Mock internal weth;
    ERC20Mock internal usdc;
    ProxyOwnedAuthWrapper internal wrapper;

    // An account controlled by the adversary, a solver: it signs an ordinary order through the wrapper, used as
    // `WrapperParams.target`, and receives the proceeds.
    uint256 internal attackerKey;
    address internal attacker;
    ForwardingProxy internal attackerProxy;

    // An honest user of the same wrapper, who never signs anything.
    address internal victim;
    ForwardingProxy internal victimProxy;

    function setUp() public {
        attackerKey = uint256(keccak256("attacker"));
        attacker = vm.addr(attackerKey);
        victim = makeAddr("victim");

        weth = new ERC20Mock();
        usdc = new ERC20Mock();

        // Register the wrapper as a solver so it can call settle, and the test contract so it can call
        // wrappedSettle.
        MockCowAuthentication auth = new MockCowAuthentication();
        settlement = new MockGPv2Settlement(auth, SETTLEMENT_DOMAIN_SEPARATOR);
        wrapper = new ProxyOwnedAuthWrapper(ICowSettlement(address(settlement)));
        auth.setSolver(address(wrapper), true);
        auth.setSolver(address(this), true);

        // Each user holds WETH in their own proxy, approved for trading as CoW Protocol requires.
        attackerProxy = _deployFundedProxy(attacker);
        victimProxy = _deployFundedProxy(victim);

        // Liquidity for the settlement to pay out the bought USDC.
        usdc.mint(address(settlement), 2 * BUY_AMOUNT);
    }

    // -----------------------------------------------------------------------
    // Settlement order digest collision
    // -----------------------------------------------------------------------

    /// @dev The attacker's own order settles: their proxy's WETH is sold and they receive the USDC.
    function test_wrappedSettle_fillsCommittedOrderOfOwnProxy() public {
        (bytes memory wrapperData, bytes memory orderData, uint32 validTo, bytes32 orderAppData) = _attackerOrder();
        ICowSettlement.Trade[] memory trades = new ICowSettlement.Trade[](1);
        trades[0] = _buildTrade(address(attackerProxy), attacker, validTo, orderAppData);

        wrapper.wrappedSettle(_settleData(trades), _chained(wrapperData));

        bytes32 settlementOrderDigest =
            _orderDigest(wrapper.SETTLEMENT_DOMAIN_SEPARATOR(), CowAuthLibrary.SETTLEMENT_ORDER_TYPE_HASH, orderData);
        assertEq(
            settlement.filledAmount(abi.encodePacked(settlementOrderDigest, address(attackerProxy), validTo)),
            SELL_AMOUNT
        );
        assertEq(weth.balanceOf(address(attackerProxy)), 0, "attacker's WETH not sold");
        assertEq(usdc.balanceOf(attacker), BUY_AMOUNT, "attacker didn't receive the USDC");
    }

    function test_wrappedSettle_rejectsOtherProxyWithSameOrderDigest() public {
        (bytes memory wrapperData, bytes memory orderData, uint32 validTo, bytes32 orderAppData) = _attackerOrder();

        // The solver tries to settle the attacker's order together with a copy of it owned by the victim's proxy.
        // Both trades have the same order data, so the settlement computes the same order digest for them.
        ICowSettlement.Trade[] memory trades = new ICowSettlement.Trade[](2);
        trades[0] = _buildTrade(address(attackerProxy), attacker, validTo, orderAppData);
        trades[1] = _buildTrade(address(victimProxy), attacker, validTo, orderAppData);

        // The victim's proxy forwards `isValidSignature` to the wrapper, which only committed the order for the
        // attacker's proxy, so the settlement rejects the victim's trade.
        bytes32 settlementOrderDigest =
            _orderDigest(wrapper.SETTLEMENT_DOMAIN_SEPARATOR(), CowAuthLibrary.SETTLEMENT_ORDER_TYPE_HASH, orderData);
        vm.expectRevert(abi.encodeWithSelector(CowAuthWrapper.UnknownOrder.selector, settlementOrderDigest));
        wrapper.wrappedSettle(_settleData(trades), _chained(wrapperData));
    }

    /// @dev The attacker signs an ordinary order through the wrapper: sell WETH from their proxy for USDC sent
    ///      to them.
    function _attackerOrder()
        internal
        view
        returns (bytes memory wrapperData, bytes memory orderData, uint32 validTo, bytes32 orderAppData)
    {
        WrapperParams memory params = WrapperParams({target: attacker, amount: 42_000e18, label: "my-wrapper-label"});
        bytes32 nestedAppData = keccak256("collision-app-data");
        (, orderAppData) = _appDataHashes(nestedAppData, params);

        validTo = uint32(block.timestamp + 1 hours);
        orderData =
            _buildEncodeData(address(weth), address(usdc), attacker, SELL_AMOUNT, BUY_AMOUNT, validTo, orderAppData, 0);

        bytes32 wrapperOrderDigest = _orderDigest(
            wrapper.WRAPPER_DOMAIN_SEPARATOR(), wrapper.ORDER_PLUS_WRAPPER_AND_APP_DATA_TYPE_HASH(), orderData
        );
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(attackerKey, wrapperOrderDigest);
        wrapperData = _buildWrapperData(nestedAppData, orderData, abi.encodePacked(r, s, v), params);
    }

    // -----------------------------------------------------------------------
    // Helpers
    // -----------------------------------------------------------------------

    function _deployFundedProxy(address user) internal returns (ForwardingProxy proxy) {
        proxy = new ForwardingProxy(IERC1271(address(wrapper)));
        wrapper.setProxy(user, address(proxy));
        weth.mint(address(proxy), SELL_AMOUNT);
        // Read the relayer first: `vm.prank` would otherwise apply to the `vaultRelayer()` call.
        address vaultRelayer = settlement.vaultRelayer();
        vm.prank(address(proxy));
        weth.approve(vaultRelayer, type(uint256).max);
    }

    /// @notice A GPv2 trade for the order built by `_buildEncodeData`, owned by the EIP-1271 account `orderOwner`.
    function _buildTrade(address orderOwner, address receiver, uint32 validTo, bytes32 orderAppData)
        internal
        pure
        returns (ICowSettlement.Trade memory)
    {
        return ICowSettlement.Trade({
            sellTokenIndex: 0,
            buyTokenIndex: 1,
            receiver: receiver,
            sellAmount: SELL_AMOUNT,
            buyAmount: BUY_AMOUNT,
            validTo: validTo,
            appData: orderAppData,
            feeAmount: 0,
            flags: EIP1271_SELL_ORDER_FLAGS,
            executedAmount: 0,
            // An EIP-1271 signature is the owner followed by the data passed to `isValidSignature`.
            signature: abi.encodePacked(orderOwner)
        });
    }

    /// @notice Settles `trades` of WETH for USDC at 1 WETH = 2000 USDC, exactly the orders' limit price.
    function _settleData(ICowSettlement.Trade[] memory trades) internal view returns (bytes memory) {
        address[] memory tokens = new address[](2);
        tokens[0] = address(weth);
        tokens[1] = address(usdc);
        uint256[] memory clearingPrices = new uint256[](2);
        clearingPrices[0] = BUY_AMOUNT;
        clearingPrices[1] = SELL_AMOUNT;
        return abi.encodeCall(ICowSettlement.settle, (tokens, clearingPrices, trades, _emptyInteractions()));
    }

    // The helpers below are the same as in `CowAuthWrapperTest`.

    function _chained(bytes memory wrapperData) internal pure returns (bytes memory) {
        return abi.encodePacked(uint16(wrapperData.length), wrapperData);
    }

    function _appDataHashes(bytes32 nestedAppData, WrapperParams memory params)
        internal
        view
        returns (bytes32 wrapperParamsHash, bytes32 orderAppData)
    {
        wrapperParamsHash = keccak256(
            abi.encode(WRAPPER_PARAMS_TYPE_HASH, params.target, params.amount, keccak256(bytes(params.label)))
        );
        orderAppData =
            keccak256(abi.encodePacked(wrapper.WRAPPER_AND_APP_DATA_TYPE_HASH(), nestedAppData, wrapperParamsHash));
    }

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

    function _emptyInteractions() internal pure returns (ICowSettlement.Interaction[][3] memory) {} // solhint-disable-line no-empty-blocks
}

// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8;

import {IERC1271} from "openzeppelin-contracts/contracts/interfaces/IERC1271.sol";
import {IERC20} from "openzeppelin-contracts/contracts/interfaces/IERC20.sol";
import {CowAuthLibrary} from "src/CowAuthWrapper.sol";
import {ICowAuthentication, ICowSettlement} from "src/CowWrapper.sol";

/// @title MockGPv2Settlement
/// @notice A minimal stand-in for `GPv2Settlement` that settles trades the way the real contract does, for the
///         one kind of trade the auth wrapper tests need: fill-or-kill sell orders with ERC-20 balances and the
///         EIP-1271 signing scheme.
/// @dev Like the real settlement, for each trade it computes the order digest from the trade fields (without the
///      owner), takes the owner from the first 20 bytes of the signature, calls the owner's `isValidSignature`
///      with the rest of the signature, records the fill under the orderUid `digest ‖ owner ‖ validTo`, pulls the
///      sell tokens from the owner and pays the buy tokens to the receiver at the clearing prices.
///      Simplifications: the settlement is its own vault relayer, so owners approve it directly; interactions
///      must be empty; any other order kind, balance or signing scheme reverts.
contract MockGPv2Settlement is ICowSettlement {
    /// @dev The trade flags of a fill-or-kill sell order with ERC-20 balances and the EIP-1271 signing scheme.
    uint256 internal constant SUPPORTED_FLAGS = 2 << 5;
    bytes32 internal constant KIND_SELL = keccak256("sell");
    bytes32 internal constant BALANCE_ERC20 = keccak256("erc20");

    error NotASolver(address caller);
    error UnsupportedTradeFlags(uint256 flags);
    error UnsupportedInteractions();
    error OrderExpired(uint32 validTo);
    error OrderFilled(bytes orderUid);
    error LimitPriceNotRespected(uint256 executedBuyAmount, uint256 buyAmount);
    error InvalidEip1271Signature(address owner, bytes32 orderDigest);
    error TokenTransferFailed(IERC20 token);

    // Names must match the ICowSettlement getters they implement.
    // solhint-disable-next-line immutable-vars-naming
    ICowAuthentication public immutable authenticator;
    // solhint-disable-next-line immutable-vars-naming
    bytes32 public immutable domainSeparator;

    mapping(bytes orderUid => uint256 amount) public filledAmount;

    constructor(ICowAuthentication authenticator_, bytes32 domainSeparator_) {
        authenticator = authenticator_;
        domainSeparator = domainSeparator_;
    }

    function vaultRelayer() external view returns (address) {
        return address(this);
    }

    function setPreSignature(bytes calldata, bool) external pure {
        revert UnsupportedTradeFlags(3 << 5);
    }

    function settle(
        address[] calldata tokens,
        uint256[] calldata clearingPrices,
        Trade[] calldata trades,
        Interaction[][3] calldata interactions
    ) external {
        require(authenticator.isSolver(msg.sender), NotASolver(msg.sender));
        require(
            interactions[0].length == 0 && interactions[1].length == 0 && interactions[2].length == 0,
            UnsupportedInteractions()
        );
        for (uint256 i = 0; i < trades.length; ++i) {
            _settleTrade(tokens, clearingPrices, trades[i]);
        }
    }

    function _settleTrade(address[] calldata tokens, uint256[] calldata clearingPrices, Trade calldata trade) internal {
        require(trade.flags == SUPPORTED_FLAGS, UnsupportedTradeFlags(trade.flags));
        // Expiry check as in GPv2, which compares against `block.timestamp` too.
        // forge-lint: disable-next-line(block-timestamp)
        require(trade.validTo >= block.timestamp, OrderExpired(trade.validTo)); // solhint-disable-line gas-strict-inequalities

        IERC20 sellToken = IERC20(tokens[trade.sellTokenIndex]);
        IERC20 buyToken = IERC20(tokens[trade.buyTokenIndex]);
        bytes32 orderDigest = _orderDigest(address(sellToken), address(buyToken), trade);

        address owner = address(bytes20(trade.signature[:20]));
        require(
            IERC1271(owner).isValidSignature(orderDigest, trade.signature[20:]) == IERC1271.isValidSignature.selector,
            InvalidEip1271Signature(owner, orderDigest)
        );

        bytes memory orderUid = abi.encodePacked(orderDigest, owner, trade.validTo);
        require(filledAmount[orderUid] == 0, OrderFilled(orderUid));
        filledAmount[orderUid] = trade.sellAmount;

        uint256 executedBuyAmount =
            trade.sellAmount * clearingPrices[trade.sellTokenIndex] / clearingPrices[trade.buyTokenIndex];
        // solhint-disable-next-line gas-strict-inequalities
        require(executedBuyAmount >= trade.buyAmount, LimitPriceNotRespected(executedBuyAmount, trade.buyAmount));

        address receiver = trade.receiver == address(0) ? owner : trade.receiver;
        require(
            sellToken.transferFrom(owner, address(this), trade.sellAmount + trade.feeAmount),
            TokenTransferFailed(sellToken)
        );
        require(buyToken.transfer(receiver, executedBuyAmount), TokenTransferFailed(buyToken));
    }

    /// @dev The EIP-712 order digest in the settlement domain, as `GPv2Order.hash` computes it. It doesn't include
    ///      the order owner.
    function _orderDigest(address sellToken, address buyToken, Trade calldata trade) internal view returns (bytes32) {
        // Encoded in two parts to stay within the stack limit; the concatenation is the EIP-712 `encodeData`.
        bytes memory head = abi.encode(
            CowAuthLibrary.SETTLEMENT_ORDER_TYPE_HASH,
            sellToken,
            buyToken,
            trade.receiver,
            trade.sellAmount,
            trade.buyAmount
        );
        bytes memory tail =
            abi.encode(trade.validTo, trade.appData, trade.feeAmount, KIND_SELL, false, BALANCE_ERC20, BALANCE_ERC20);
        bytes32 structHash = keccak256(abi.encodePacked(head, tail));
        return keccak256(abi.encodePacked("\x19\x01", domainSeparator, structHash));
    }
}

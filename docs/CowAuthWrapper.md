# CoW Auth Wrapper (`CowAuthWrapper`)

[`src/CowAuthWrapper.sol`](../src/CowAuthWrapper.sol) is extension of 
[CoW Protocol Atomic Bundles](https://docs.cow.fi/cow-protocol/reference/contracts/periphery/wrapper) whose wrapper data is **authorized by the user**, removing the necessity to trust the solver on supplied parameters. [`src/examples/BasicAuthWrapper.sol`](../src/examples/BasicAuthWrapper.sol) is a minimal
concrete example.

## What it does

A plain `CowWrapper` runs custom logic around a settlement, but its `wrapperData`, while initially supplied by the user, can be
tampered by a solver, and this can pose a security risk. For example, if a wrapper receives a parameter `receiver` which states
the address to send the proceeds of an operation, the solver could replace with their own address and steal the entire value
of the receiver. Therefore, a plain wrapper cannot rely on wrapper data if it leads to any significant funds being at risk.

`CowAuthWrapper` is designed to remove this issue. The user's CoW order commits to the `wrapperData` as part of the signature
normally used to create the CoW Protocol Order. As part of using the `CowAuthWrapper` as a base contract, many of the necessary
security checks are already covered:

- the parameters the solver passed are exactly the ones committed in the order
- the signature of the order is correct
- after settling, the settlement actually filled that order

The parameters that reach your wrapper logic (`_authedWrap`) can therefore be trusted as the user's
intent.

## When to use it

Use a `CowAuthWrapper` when the parameters of a wrapper are sensitive and cannot rely on trust of a
solver. For example, if your wrapper must act directly upon users funds or on the account of a user.

Use a plain `CowWrapper` (see [`src/examples/EmptyWrapper.sol`](../src/examples/EmptyWrapper.sol)) when any solver-supplied wrapper data is
harmless. A good example of this is a Flash Loan wrapper. It is simpler and cheaper.

## How it works

By making use of the [Cow Settlement contract's EIP-1271 signing capability](https://docs.cow.fi/cow-protocol/reference/core/signing-schemes#erc-1271), the authorization of an order can be replaced for the wrapper's own needs. 

#[CoW Auth Wrapper System Diagram](./CowAuthWrapper.png)

The general flow is:

1. A solver calls `wrappedSettle(settleData, chainedWrapperData)`. As with any `CowWrapper`, the caller
   must be an authenticated solver, and the wrapper slices out its own `wrapperData`.
2. `_wrap` unpacks `wrapperData` (layout below) and validates the order:
   - It recomputes the `orderAppData` from `nestedAppData` and the wrapper params, and requires it to
     equal the `appData` field of the embedded order.
   - It computes two digests of the order: the **settlement digest** (CoW's own domain separator and
     `Order` type, i.e. what the settlement will check) and the **wrapper digest** (this wrapper's
     domain separator, and an `Order` type whose `appData` field is expanded into the
     `WrapperAndAppData` struct).
   - It checks the user's authorization over the wrapper digest, from the account returned by
     `_authorizingOwner`. A 65-byte ECDSA signature `[r ‖ s ‖ v]` must recover to that account, and the
     account must not have revoked the digest. If `v == 0`, the account must instead have pre-approved
     the digest with `setPreApprovedHash`.
   - It records the order in transient storage, keyed by the settlement digest, and reads the order's
     current `filledAmount`.
3. `_wrap` calls your `_authedWrap(settleData, wrapperParams, remainingWrapperData)`. This is where the
   concrete wrapper's logic runs. It must call `_next` to continue the chain and, eventually, call
   `settle`.
4. During `settle`, the settlement calls `isValidSignature(settlementDigest, …)` on the order owner. It
   returns the EIP-1271 magic value only if `_wrap` recorded that exact digest in this transaction.
   Otherwise it reverts with `UnknownOrder`.
5. After the chain returns, `_wrap` requires the order's `filledAmount` to have increased, and reverts
   with `OrderNotFilled` otherwise. This stops a solver from triggering `_authedWrap`'s side effects
   without actually settling the order.

The wrapper's own `wrapperData` has this layout:

| Bytes       | Content                                                                                                             |
| ----------- | ------------------------------------------------------------------------------------------------------------------- |
| `[0:32]`    | `nestedAppData`: the ordinary CoW app-data hash, not including the wrapper call (see below)                         |
| `[32:416]`  | The CoW order, EIP-712 encoded (string fields pre-hashed to `bytes32`). The appData within should be `orderAppData` |
| `[416:481]` | 65 byte signature data `[r ‖ s ‖ v]`. Set `v == 0` to specify usage of the pre-approved-hash                        |
| `[481:]`    | The wrapper-specific params, in whatever encoding the concrete wrapper chooses                                      |

Because the wrapper digest uses a distinct domain separator, a signature for an auth-wrapped order can't
be replayed as a plain CoW order, and vice versa. The domain's `name` and `version` are chosen by the
concrete wrapper (readable through EIP-5267 `eip712Domain()`), so the user's wallet shows which wrapper they
are signing for. As long as the concrete wrapper supplies type hashes built in EIP-712 canonical order
(referenced types sorted alphabetically by name), a standard wallet's `eth_signTypedData_v4` produces exactly the wrapper digest,
and the user sees the wrapper params in the signing prompt rather than an opaque hash.

Backends can detect an auth wrapper with
`IERC165(wrapper).supportsInterface(type(ICowAuthWrapper).interfaceId)`, then use the
`ICowAuthWrapper` getters to rebuild the digests.

## Two app-data hashes

An order settled through a `CowAuthWrapper` involves **two distinct app-data hashes** which are both derived from the 
original appData JSON document. Throughout the
code whenever possible they are named `nestedAppDataHash` or `orderAppDataHash`.

- **`nestedAppDataHash`**: the *ordinary* CoW app-data hash, i.e. `keccak256` of the app-data document
  **excluding** this wrapper's own call. Because it excludes the wrapper call it has no self-reference and
  can be computed client-side. It is the first field of the `WrapperAndAppData` struct and the first 32
  bytes of the wrapper's on-chain `wrapperData`.

- **`orderAppDataHash`**: the value actually placed in the CoW order's on-chain `appData` field and signed by
  the user. It is the EIP-712 `hashStruct(WrapperAndAppData)`:

  ```
  orderAppDataHash = keccak256(WRAPPER_AND_APP_DATA_TYPE_HASH ‖ nestedAppData ‖ hashStruct(wrapperParams))
  hashStruct(wrapperParams) = keccak256(WRAPPER_PARAMS_TYPE_HASH ‖ _wrapperEncodeData(wrapperParams))
  ```

  `_wrap` recomputes it from `wrapperData` and requires the embedded order's `appData` field to match.
  This is what binds the solver-supplied wrapper params to the order the user signed. Off-chain services
  can compute it without knowing the wrapper's param encoding through the
  `computeOrderAppData(nestedAppData, wrapperParams)` view, which takes the app-data **document** and
  hashes it.

> The CoW `Order` struct's field is canonically named `appData` (renaming it would break the settlement
> digest); for an auth-wrapped order the **value** in that field is the `orderAppDataHash`.

## Writing your own auth wrapper

Inherit from `CowAuthWrapper` and provide:

- **Constructor arguments**:
  - `domainName` and `domainVersion`: your wrapper's EIP-712 domain, shown to users when signing (e.g.
    the same value as `name()`, and `"1"`).
  - `orderTypeHash`, `wrapperAndAppDataTypeHash` and `wrapperParamsTypeHash`: the EIP-712 type hashes of the
    `Order` struct whose `appData` is the envelope, of the envelope
    `WrapperAndAppData(bytes32 nestedAppData,<YourParamsType> wrapperData)`, and of your params struct. Each is the
    `keccak256` of the struct's definition followed by the definitions of every struct type it references, directly
    or not, sorted by name. For `Order`, start from `CowAuthLibrary.SETTLEMENT_ORDER_TYPE_STRING`. Build the envelope
    definition with `CowAuthLibrary.wrapperAndAppDataTypeDef("<YourParamsType>")` rather than writing it out: its
    shape is fixed by how the base contract hashes it. A function call can't initialize a constant, so compute the
    two type hashes that include the envelope in private pure functions called in the constructor arguments, and
    keep the params type hash a constant, as [`BasicAuthWrapper`](../src/examples/BasicAuthWrapper.sol) does.
    The constructor doesn't check them. A wrong one doesn't put funds at risk, but no order through the wrapper
    can ever be filled: check them in your tests against `vm.eip712HashType`. Don't name your constants like the
    inherited immutables (e.g. `WRAPPER_PARAMS_TYPE_HASH`): inside your contract those names refer to the
    immutables, which are still zero while the constructor arguments are evaluated.
- **`_authorizingOwner(orderData, params)`**: the account whose signature or pre-approval should be signing the
  order. It's OK for this value to be supplied as part of the signed `wrapperData`.
- **`_authedWrap(settleData, params, remaining)`**: your logic. It must call `_next(settleData, remaining)`.
- **`validateWrapperData`** and **`name`**, as for any `CowWrapper`.
- **`_wrapperEncodeData(params)`**: returns the EIP-712 `encodeData` of your params, **without** the type
  hash.
- Optionally, **`_settlementOrderOwner`**: override it if the CoW order owner isn't the wrapper itself,
  e.g. a smart account that forwards `isValidSignature` to the wrapper. This is the contract that the Settlement
  will call to validate the EIP-1271. It is possible to create a situation that can let one user spend another user's funds: read
  [Security pitfall while using `_settlementOrderOwner`](#security-pitfall-while-using-_settlementorderowner) before overriding it.

### Implementing `_wrapperEncodeData`

`_wrapperEncodeData` transforms the raw wrapper params into their EIP-712
[`encodeData`](https://eips.ethereum.org/EIPS/eip-712#definition-of-encodedata).

**If your params only have atomic fields** (`address`, `bool`, `uintN`, `intN`, `bytesN`; no `string`,
`bytes`, arrays or nested structs), their `abi.encode` already is their `encodeData`, so you can return the raw
params unchanged:

```solidity
// wrapperData = abi.encode(target, amount)
function _wrapperEncodeData(bytes calldata wrapperData) internal pure override returns (bytes memory) {
    return wrapperData;
}
```

**If your params have other fields**, decode them and re-encode them with each `string`, `bytes`, array or
nested struct replaced by its hash. As an example, [`BasicAuthWrapper`](../src/examples/BasicAuthWrapper.sol)
has a field `string label`, so we need to re-encode:

```solidity
function _wrapperEncodeData(bytes calldata wrapperData) internal pure override returns (bytes memory) {
    WrapperParams memory params = abi.decode(wrapperData, (WrapperParams));
    return abi.encode(params.target, params.amount, keccak256(bytes(params.label)));
}
```


> [!WARNING]
> `_wrapperEncodeData` must cover **all** of the data it receives. Each byte has to either be passed through
> unchanged or be folded into a hash (the `hashStruct` of a nested struct, or the `keccak256` of a dynamic
> value) that is part of the returned encoding. If any of the params is left out, a solver can change it without
> invalidating the signature.

## Funding the order

The settlement pulls the sell tokens from the order owner, and the order owner needs to be able to operate via EIP-1271--aka through a contract. So the user's funds have to reach that contract somehow. There are two currently known ways to do this.

### 1. The wrapper pulls the user's funds

The user approves the wrapper to spend the sell token. In `_authedWrap`, the wrapper transfers the user's funds to
itself (with the authorized params, e.g. the user's address and the amount), and the wrapper itself is the order owner.

- **Benefits**: simple. Nothing extra to deploy, and the user needs only one approval, as with a plain CoW order.
  It also costs the least gas: one transfer into the wrapper and no extra contract calls.
- **Drawbacks**: in practice, only fill-or-kill sell orders work. The wrapper must pull the funds *before*
  settling, without knowing how much the settlement will use:
  - **Buy orders** sell an amount that is only known once settled. The wrapper has to pull the order's full
    `sellAmount` and then send back what wasn't used, which costs extra and adds code.
  - **Partially fillable orders** settle over several transactions, each with an unknown fill. Each fill needs
    its own pull and refund, and the wrapper has to track how much of each order it has already funded.

### 2. A proxy contract holds the user's funds

A contract is deployed for the user (e.g. a minimal proxy at a deterministic address) to hold their funds. The
proxy is the order owner and implements `isValidSignature` by forwarding
the call to the wrapper. The wrapper overrides `_settlementOrderOwner` to inform on the proxy address.
Each user needs their own proxy, and the proxy must call the wrapper itself: see
[Security pitfall while using `_settlementOrderOwner`](#security-pitfall-while-using-_settlementorderowner).

- **Benefits**: buy orders and partially fillable orders work. The funds sit in the proxy, so the settlement
  pulls exactly the amount each fill needs, with nothing to refund and nothing to track across fills.
- **Drawbacks**: more complex, and more gas. The proxy has to be deployed (once per user), the user has to
  move funds into it, and each signature check costs an extra call from the proxy to the wrapper.

## Security pitfall while using `_settlementOrderOwner`

GPv2 doesn't tell `isValidSignature` who owns the order it's checking. It passes the order digest, which
doesn't include the owner, and signature bytes chosen by the solver. So the wrapper records each approval for the pair (order digest, `_settlementOrderOwner`) to prevent funds from being accessed from the wrong proxy.

This only protects users if `_settlementOrderOwner` **does not pool funds from multiple users.** Any order 
that one of its authorizing owners signs can spend everything the order owner holds.

## Things to keep in mind

- **Partially fillable orders re-run your logic.** The authorization isn't consumed on use. A
  fill-or-kill order can only be settled once (the settlement rejects refills), but each fill of a
  partially fillable order runs `_authedWrap` again with the same params. Design for that, or require
  fill-or-kill orders.
- **Orders can be revoked, permanently.** `setPreApprovedHash(wrapperOrderDigest, false)` marks the digest
  as consumed. This cancels the order whether it was pre-approved or ECDSA-signed, and it can never be
  approved again, even by the owner.
- **`settleData` is still unverified**. While the order digest supplied by the settlement program in
  `isValidSignature` is checked, the settle data itself is not.

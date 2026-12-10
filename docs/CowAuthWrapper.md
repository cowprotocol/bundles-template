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
     `_authorizingOwner`. A 65-byte ECDSA signature `[r ‖ s ‖ v]` must recover to that account. If
     `v == 0`, the account must instead have pre-approved the digest with `setPreApprovedHash`.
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
be replayed as a plain CoW order, and vice versa. Because the type hashes are built in EIP-712 canonical
order, a standard wallet's `eth_signTypedData_v4` produces exactly the wrapper digest, and the user sees
the wrapper params in the signing prompt rather than an opaque hash.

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

- **Constructor arguments**: `wrapperStructDef`, the full EIP-712 definition of the envelope with your
  params struct as its second field (e.g. `WrapperAndAppData(bytes32 nestedAppData,WrapperParams wrapperData)`),
  and `referencedTypeDefs`, your struct definitions concatenated in EIP-712 canonical (alphabetical)
  order. Every referenced type name must sort before `WrapperAndAppData`.
- **`_authorizingOwner(orderData, params)`**: the account whose signature or pre-approval should be signing the
  order. It's OK for this value to be supplied as part of the signed `wrapperData`.
- **`_authedWrap(settleData, params, remaining)`**: your logic. It must call `_next(settleData, remaining)`.
- **`validateWrapperData`** and **`name`**, as for any `CowWrapper`.
- Optionally, **`_wrapperSigningData(params)`**: returns the EIP-712 encoding of your params, whose `keccak256` is
  their `hashStruct` (type hash, then static fields inline, then dynamic fields replaced by their hash). **If your parameters
  are all fixed-length, then this function does not need to be supplied.**
- Optionally, **`_settlementOrderOwner`**: override it if the CoW order owner isn't the wrapper itself,
  e.g. a smart account that forwards `isValidSignature` to the wrapper. This is the contract that the Settlement
  will call to validate the EIP-1271.

## Things to keep in mind

- **Partially fillable orders re-run your logic.** The authorization isn't consumed on use. A
  fill-or-kill order can only be settled once (the settlement rejects refills), but each fill of a
  partially fillable order runs `_authedWrap` again with the same params. Design for that, or require
  fill-or-kill orders.
- **Pre-approvals are revoked permanently.** `setPreApprovedHash(hash, false)` marks the hash as
  consumed, and it can never be approved again, even by the owner.
- **`settleData` is still unverified**. While the order digest supplied by the settlement program in
  `isValidSignature` is checked, the settle data itself is not.

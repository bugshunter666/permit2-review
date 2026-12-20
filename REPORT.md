# Permit2: review of the deployed contract against its own documented guarantees

Independent review, December 2026. Author: Ahmed Ayman (bugshunter666).
This is a review of one deployed contract's stated guarantees, not a full security audit. It found no vulnerabilities. It records exactly what was checked, what held, and the limits of the check.

## 1. Scope

| Item | Value |
| --- | --- |
| Contract | Permit2 (`AllowanceTransfer`, `SignatureTransfer`, `EIP712`, `PermitHash`, `SignatureVerification`, `Allowance`) |
| Chain | Ethereum mainnet (chain id 1) |
| Address | `0x000000000022D473030F116dDEE9F6B43aC78BA3` |
| Verified source | Sourcify, `runtimeMatch: match`, `creationMatch: match`, verified 2024-08-08 |
| Compiler | solc 0.8.17+commit.8df45f5f (optimizer settings not published in the verification record) |
| Deployed bytecode | 9,152 bytes |
| Source size | 907 lines across 12 files (core + interfaces + libraries) |
| Evidence block | 26,670,470 |

The source reviewed is the source Sourcify matched to the deployed bytecode, not a copy from the repository. Every line below refers to that source. Line numbers are from those files.

## 2. Method

1. Read all 907 lines of the core, interfaces and libraries. Nothing was skipped as "obviously fine".
2. Collect the guarantees the contract makes about itself: the NatSpec on the interfaces, and the EIP-712 comment block.
3. For each guarantee, find the code that is supposed to enforce it, then look for a path that reaches the same state without passing through that code.
4. Recompute the cryptographic constants and the domain separator from source, independently of the contract, and compare them to what the chain returns.
5. Record the result as held, held with a caveat, or broken. A guarantee that only holds because of an assumption outside the contract is listed as a caveat, not as held.

No fuzzing, no formal verification, no gas analysis. Those are stated as limits, not omissions.

## 3. Guarantees tested

### G1. "Setting amount to type(uint160).max sets an unlimited approval"
Source: `IAllowanceTransfer.sol` L78 and L122.

Enforcement: `AllowanceTransfer.sol` L81-90. `_transfer` reads the stored amount; when it equals `type(uint160).max` the branch that decrements is skipped entirely, so an unlimited allowance is never consumed. Any other amount is decremented by the transferred amount after an explicit `amount > maxAmount` check, so the subtraction at L87 cannot underflow even though it is `unchecked`.

Verdict: held.

### G2. "The packed allowance also holds a nonce, which will stay unchanged in approve"
Source: `IAllowanceTransfer.sol` L121.

Enforcement: `approve` (L26-30) calls `Allowance.updateAmountAndExpiration`, which writes only `amount` and `expiration` (L34-42). The nonce field of the packed word is untouched, and `pack` is never called on this path.

Verdict: held. The consequence is worth stating plainly, because it is a user-facing property rather than a bug: an `approve` call cannot cancel a permit signature the owner signed earlier and never spent. That signature still carries the current nonce and remains valid until its own deadline, and using it overwrites the amount and expiration set by `approve`. The only way to cancel outstanding signatures is `invalidateNonces`. See O3.

### G3. "Can't invalidate more than 2**16 nonces per transaction"
Source: `IAllowanceTransfer.sol` L163.

Enforcement: `invalidateNonces` L116-122. A non-increasing target reverts `InvalidNonce`; then `delta = newNonce - oldNonce` is capped at `type(uint16).max` inside an `unchecked` block, so the cap is enforced before any overflow could matter.

Verdict: held.

### G4. "May fail if the owner's nonce was invalidated in-flight by invalidateNonce"
Source: `IAllowanceTransfer.sol` L126 and L133.

Enforcement: `_updateApproval` L138 reverts `InvalidNonce` unless the signed nonce equals the stored nonce, and `updateAll` stores `nonce + 1` (L19-22). A permit is therefore single-use per (owner, token, spender) triple.

Verdict: held. Note that the spender written by `permit` is `permitSingle.spender` from the signed struct (L39, L49), not `msg.sender`. A relayer can submit someone else's signed permit, but cannot redirect it, because the spender is inside the signed payload. That is the correct choice and it removes the front-running problem that plain ERC-2612 permits have.

### G5. "Do not need to pass in spender address as it is required that it is msg.sender" and "a user still signs over a spender address"
Source: `ISignatureTransfer.sol` L49-50.

Enforcement: `PermitHash.sol` L62 and L78 hash `msg.sender` into the digest as the spender. The signer's typed data contains the spender field, so the digest only verifies when the signature was made for the caller.

Verdict: held. A signature made for one spender is unusable by another, and a relayer cannot replay it against a different caller.

### G6. Bitmap nonces "prevent against signature replay", unordered
Source: `ISignatureTransfer.sol` L60-64.

Enforcement: `_useUnorderedNonce` L150-156. The stored word is XORed with the bit and the result is inspected: if the bit was already set, the XOR clears it and `flipped & bit == 0` reverts. Because the write happens in the same statement as the read, two transfers cannot both consume the same bit within one transaction.

Verdict: held. The call order at L63 and L111 puts nonce consumption before signature verification; a failed verification reverts the whole call, so the nonce is not burned by a bad signature.

### G7. "The index, or wordPosition is capped at type(uint248).max"
Source: `ISignatureTransfer.sol` L64.

Enforcement: `bitmapPositions` L142-145: `wordPos = uint248(nonce >> 8)`, `bitPos = uint8(nonce)`. The 256-bit nonce is split 248/8 with no overlap and no truncation of the high bits.

Verdict: held.

### G8. Batch transfers: "Recipients and amounts correspond to the index of the signed token permissions array"
Source: `ISignatureTransfer.sol` L39-40.

Enforcement: `SignatureTransfer.sol` L106-126. Length equality is checked (L109) before the loop, each index is checked against its own permitted amount (L119), and each transfer uses the same index for token and recipient (L123). A spender cannot pair one token's permission with another token's slot.

Verdict: held.

### G9. "If the spender does not need to transfer the number of tokens permitted, the spender can request amount 0"
Source: `ISignatureTransfer.sol` L15.

Enforcement: batch path L121 skips the transfer when `requestedAmount == 0`. The single-token path has no zero check and simply performs a `safeTransferFrom` of 0, which is a no-op on every standard ERC-20.

Verdict: held, with an asymmetry that is harmless but worth knowing for integrators writing calldata by hand.

### G10. EIP-712: "Maintains cross-chain replay protection in the event of a fork"
Source: `EIP712.sol` L7.

Enforcement: the domain separator is cached with the chain id it was built for (L19-22) and rebuilt whenever `block.chainid` differs (L26-30). A fork that keeps the same chain id is out of scope of the claim, and no contract can do better.

Verdict: held. Independently confirmed: rebuilding the separator from the source constants (`EIP712Domain(string name,uint256 chainId,address verifyingContract)`, name `Permit2`, chain id 1, the deployed address) produces `0x866a5aba21966af95d6c7ab78eb2b2fc913915c28be3b9aa07cc04ff903e3f28`, which is what `DOMAIN_SEPARATOR()` returns on chain at block 26,670,470.

## 4. Observations

These are not vulnerabilities. They are properties a careful integrator or user should know, each traced to a line.

O1. The witness type string is chosen by the caller and hashed verbatim (`PermitHash.sol` L90, L102: `keccak256(abi.encodePacked(STUB, witnessTypeString))`). Permit2 does not constrain its content beyond what the signature requires. Forgery is not possible, because a digest built from a different type string will not verify against a signature made for another. The risk sits with wallets and front ends: a signer approves a structured message that the integrator assembled, and if the type string a UI displays differs from the one submitted, the user approves a meaning they were not shown. Integrators should construct the type string from a constant, never from user or caller input.

O2. Deadlines are inclusive. `permit` reverts only when `block.timestamp > sigDeadline` (L34, L44), and allowance expiry is checked the same way (L79). A signature remains usable in the exact second named as its deadline. This is consistent throughout the contract; it matters only to integrators computing deadlines from off-chain clocks.

O3. `approve` does not bump the nonce (G2). A user who wants to cancel a signed permit must call `invalidateNonces`, not `approve` with zero. `lockdown` has the same shape: it zeroes the amount for each pair (L106) but leaves expiration and nonce, so it cancels the allowance a spender currently has, not the signatures outstanding against it.

O4. `invalidateNonces` accepts a target far above the current nonce and jumps there, capped at 65,535 per call (G3). Jumping to `type(uint48).max` therefore takes several transactions, which is a deliberate cost, not a defect.

O5. `_transfer` reads the allowance into storage, decrements it, then calls `safeTransferFrom` (L77-93). The transfer happens after the state write, and the contract has no reentrancy guard. A malicious token could re-enter `transferFrom`. The allowance has already been decremented at that point, and the second call is bounded by whatever remains, so the exposure is the same as calling twice in one transaction: no double spend of a single allowance. This is worth naming because Permit2 supports arbitrary ERC-20s, including ones with transfer hooks.

O6. `Allowance.updateAll` sets `storedExpiration = expiration == 0 ? block.timestamp : expiration` (L24). A permit with expiration 0 therefore creates an allowance that is already expired for every block after the one it was set in. This is a usable "expire now" signal, and it is not documented on the interface.

## 5. What this review did not cover

- The solmate `ERC20` and `SafeTransferLib` dependencies, except where their behaviour is assumed in O5.
- ERC-1271 wallet implementations. `SignatureVerification` L42-45 accepts any contract signer that returns the magic value; the security of that path is the wallet's, not Permit2's.
- Integrator contracts that call Permit2, which is where most real incidents with Permit2 have happened.
- Off-chain signing flows, EIP-712 display, and the type-string assembly described in O1.
- Gas, storage layout upgrades, and anything that would need fuzzing or formal methods.

## 6. Conclusion

Ten documented guarantees were tested against the deployed bytecode. All ten hold. Six observations are recorded above; none is a vulnerability, and two of them (O1 and O3) are places where a user can be surprised by correct code.

No finding here would justify a bounty claim, and none is presented as one.

## Appendix: evidence

- Deployed bytecode: 9,152 bytes at `0x000000000022D473030F116dDEE9F6B43aC78BA3`, read at block 26,670,470.
- Sourcify: `creationMatch: match`, `runtimeMatch: match`, verified 2024-08-08.
- `DOMAIN_SEPARATOR()` on chain: `0x866a5aba21966af95d6c7ab78eb2b2fc913915c28be3b9aa07cc04ff903e3f28`. Recomputed off chain from the source constants and matched exactly.
- Typehashes recomputed from their source strings with an independent keccak-256 implementation:
  - `PermitDetails` `0x65626cad6cb96493bf6f5ebea28756c966f023ab9e8a83a7101849d5573b3678`
  - `TokenPermissions` `0x618358ac3db8dc274f0cd8829da7e234bd48cd73c4a740aede1adec9846d06a1`
  - `PermitTransferFrom` `0x939c21a48a8dbe3a9a2404a1d46691e4d39f6583d6ec6b35714604c986d80106`
  - `PermitSingle` `0xf3841cd1ff0085026a6327b620b67997ce40f282c88a8e905a7a5626e310f3d0`
  - `PermitBatch` `0xaf1b0d30d2cab0380e68f0689007e3254993c596f2fdd0aaa7f4d04f79440863`
  - `PermitBatchTransferFrom` `0xfcf35f5ac6a2c28868dc44c302166470266239195f02b0ee408334829333b766`

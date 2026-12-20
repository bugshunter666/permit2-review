# Sample review: Permit2 against its own documented guarantees

A short, real review of one deployed Ethereum contract, written to show the method rather than to hunt for a bounty.

**Method:** take the guarantees a contract makes about itself in its own code comments, find the lines that enforce each one, look for a path that reaches the same state without them, then confirm the cryptographic constants against what the chain actually returns.

**Result:** 10 guarantees tested, 10 held, 6 observations recorded, no vulnerabilities. That is the honest outcome for a contract this heavily reviewed, and a clean result with a named scope is worth more than a padded report.

- Target: Permit2, `0x000000000022D473030F116dDEE9F6B43aC78BA3` on Ethereum mainnet
- Source basis: the exact source Sourcify matched to the deployed bytecode (`runtimeMatch: match`, verified 2024-08-08), 907 lines
- Evidence: deployed bytecode size, on-chain `DOMAIN_SEPARATOR()` recomputed off chain from the source constants and matched, all six EIP-712 typehashes recomputed independently

Read the full review: [REPORT.md](REPORT.md)

## What the review covers

| Area | Checked |
| --- | --- |
| Unlimited allowance semantics | Held |
| Nonce behaviour on `approve` | Held, with a user-facing consequence |
| Nonce invalidation cap (2^16) | Held |
| Permit single-use and relayer safety | Held |
| Spender binding in signature-transfer digests | Held |
| Bitmap nonce replay protection | Held |
| Nonce word/bit split (248/8) | Held |
| Batch index alignment | Held |
| Zero-amount transfers | Held, asymmetric between single and batch |
| EIP-712 cross-fork replay protection | Held, confirmed on chain |

## Limits, stated up front

No fuzzing, no formal verification, no gas analysis, and nothing said about the integrator contracts that call Permit2, which is where the real incidents live. The review covers the 907 lines of the deployed core and nothing else.

## Who this is for

If you are shipping a contract that makes safety claims in its documentation, this is the shape of the report you get: a named scope, a list of your claims, a verdict on each with the line numbers, the places where correct code can still surprise a user, and a clear statement of what was not looked at.

Ahmed Ayman, December 2026.

# Cryptographic provenance and minimal native candidate

Review date: 2026-10-10. This is a technical inventory and source comparison, not
an independent cryptographic audit or a determination of unresolved copyright
questions. No payment-engine arithmetic or native integration changed in this review.

The subsequent decision favors existing upstream primitives and their original
licenses, without adopting carrot25519. See [the current reuse review](EXISTING-CRYPTO-PRIMITIVES.md).
The extraction below is retained as historical laboratory evidence, not the selected backend.

## Separate native receiver edition

The native edition removes the PHP Montgomery ladder. The byte adapter retains
the public method contracts, uses the replaceable upstream LGPLv3 library and
implements public coordinate conversion from RFC 7748 section 4.1. The preceding
PHP/GMP edition and its unresolved attribution are documented below. See the
[native source pins and build procedure](../native/README.md).

## Historical decisions for the PHP/GMP edition

The project root MIT license covers original project code. Declared adaptations
must preserve their upstream notices. This experimental snapshot is not cleared
as MIT-only: the recovered X25519 PHP file's licensing classification is unresolved.
Replacing that file would not resolve the notices attached to other ports.
Existing release archives were not rewritten and must not be described as cleared
by this review.

Do not infer that a translation loses upstream obligations, that a shared formula
proves copying, or that different variable names prove independent authorship.
The recovered development history records the Edwards adapter at
`492aed0b9ce3c680276e56ca8ffb1d71637ff03d`, the extended-coordinate
backend at `81439d661422a57f5404ce8da56b7ffc250d201b` and the PHP
Montgomery port at `de6c89789e751ddae6d526ca84889e21e3905b27`.
The last commit identifies the unclamped mx25519 implementation used for the
original port. Its [reference license](https://github.com/jeffro256/mx25519/blob/e808a6406b254091f4ed83bf8ea35f032da7f0b7/LICENSE)
matches the LGPLv3 text kept in this package.
A maintainer conversation does not replace the license of the selected source.

## Pinned references

- Monero beta 3.1: `b13ab0cabadeb301b2ce5282b077945e9ab3a7ba`,
  https://github.com/seraphis-migration/monero/tree/b13ab0cabadeb301b2ce5282b077945e9ab3a7ba
- Its mx25519 checkout: `420ccc2f5012ee1f8e02c1976e89620e1b0959f6`,
  https://github.com/tevador/mx25519/tree/420ccc2f5012ee1f8e02c1976e89620e1b0959f6
- carrot25519: `0b80d160f63b77827e1431f2b6d8c792763b66d3`,
  https://github.com/SlowBearDigger/carrot25519/tree/0b80d160f63b77827e1431f2b6d8c792763b66d3

On December 11 the deployed [beta 3.1 source](https://github.com/seraphis-migration/monero/tree/d80596ad18110390b6ca97a77e29aba36f4644c9/external)
and its [.gitmodules](https://github.com/seraphis-migration/monero/blob/d80596ad18110390b6ca97a77e29aba36f4644c9/.gitmodules)
confirmed the same mx25519 revision from tevador. The 376 retained vectors
were generated at `e808a64` and matched the pinned library byte for byte.
An isolated PHP extension linked that library for the two Montgomery
multiplications. It read the confirmed beta invoice and settled a newly
signed two-invoice payment on a private HF18 chain. The distributed engine
continues to use PHP/GMP. PHP port provenance and timing remain open.

| PHP component | Observed provenance | Disposition |
| --- | --- | --- |
| `Carrot/AccountSecrets.php` | Declared port of `carrot_core/account_secrets.cpp`, separators from `config.h` | Preserve Monero BSD-3 notices: 2024-2026 and 2024 respectively. |
| `Carrot/Hash.php` | Declared ports of `hash_functions.cpp` and `transcript_fixed.h` | Preserve Monero BSD-3 notices: 2024 and 2024-2026 respectively. |
| `Carrot/Enote.php` | Declared direct decomposition of `enote_utils.cpp` | Preserve Monero BSD-3 notice, 2024-2026. |
| `Carrot/Blake2b.php` | Declared port of `src/crypto/blake2b.c` | Preserve tevador BSD-3 notice, 2018-2019, and original Argon2/CC0 credit to Daniel Dinu, Dmitry Khovratovich, Jean-Philippe Aumasson and Samuel Neves, 2015. |
| `Carrot/X25519.php` | Header declares a port of mx25519; implementation uses a GMP Montgomery ladder | License clearance pending; upstream implementation has LGPLv3 notices. |
| `Carrot/Ed25519.php` | References vendored MIT Ed25519 and a constant from Monero `generators.cpp` | Record references; a constant alone does not establish a port of the complete upstream implementation. |
| `Carrot/Ed25519Fast.php` | Extended-coordinate GMP prototype integrated at `81439d66` and compared with the vendored affine implementation | Project history and its root MIT notice are traceable. Third-party clearance remains a separate question. |
| `Carrot/Scanner.php`, `Transaction.php` | Native payment integration and protocol parser, no declared specific source ports | Protocol correspondence alone does not prove copied implementation. |
| Vendored `Cryptonote.php`, `Varint.php` | MIT, Monero Integrations, 2018; embedded notices | Retain embedded notices and distributed MIT text. |
| Vendored `ed25519.php` | MIT, John Judy, 2013; embedded full license | Retain embedded notice. |
| Vendored `base58.php` | MIT attribution to Monero Integrations, MoneroPy and Paul Shapiro | Retain attribution and MIT text; original vendoring version remains unrecorded. |
| Vendored `Keccak.php` | MIT attribution to Boris Momčilović | Distribute full MIT text and preserve attribution. |

Added license documents are under `licenses/`. `LGPL-3-MX25519-REFERENCE.txt`
records the upstream reference's license; it does not declare the recovered PHP
file independently implemented, settle its classification, or establish LGPL
compliance. If the PHP work is determined to be an LGPL derivative, distribute
the applicable LGPL and incorporated GPL text and satisfy the relevant obligations.
If copyright holders grant another license, retain evidence of that grant.
Do not change the whole package's license merely on the basis of an ambiguous comment.

The MIT license copies for legacy dependencies identify their own retrieval commits;
they do not reconstruct the missing original vendoring pins. See the vendored
`ATTRIBUTION.md` for those retrieval identities.

## Candidate subset of carrot25519

The review built a laboratory-only extraction under
`runtime/crypto-provenance-20261010/minimal-carrot25519` in the parent workspace.
It contains:

- `include/carrot25519.h`.
- `src/carrot25519.c`, `src/internal.h`, `src/secure_zero.c`.
- `src/portable/portable.c`.
- Fiat-Crypto `curve25519_64.c` and `curve25519_32.c`.
- The original MIT license and Fiat-Crypto MIT license.

The only executable delta removes the fixed-base header and implements
`portable_mul_base(out, scalar)` by calling the same portable Montgomery ladder
with `u = 9`. Optimized ARM64/x86 backends, s2n assembly, ref10 fixed-base tables,
benchmarks, wallet operations and account-generation code are not included.
The original small API selector remains to preserve the existing consumer tests.
Both Fiat variants remain so AArch64 retains its 32-bit-field selection; that
architecture was not executed in this probe.

This is a permissible-source candidate according to carrot25519's documented
MIT/Fiat provenance, not evidence that every historical PHP component is cleared.
The upstream provenance checker passed on the pinned carrot25519 checkout.

| Detector operation | Minimal candidate coverage |
| --- | --- |
| ECDH `view_key * D_e` | `carrot25519_mul` |
| Normal Janus for a primary address | `carrot25519_mul_base`, now the ladder with `u=9` |
| Subaddress Janus | Still requires Edwards multiplication and conversion to Montgomery |
| Address view public key | Still requires Edwards basepoint/spend-point multiplication |
| Ownership recovery and commitment | Still requires Edwards arithmetic with G/T/H |
| Transcript, amount/anchor/payment-ID decoding | Still requires BLAKE2b and protocol logic |

Keep canonicality, curve/subgroup, scalar, length, ECDH-zero, commitment, Janus,
input-context and payment-ID checks in the detector. The raw primitive accepts
reduced encodings and returns zero for a non-invertible state; it does not validate
protocol inputs. Standard RFC7748 sodium multiplication is not an interchangeable
replacement because its scalar clamping changes the contract.

## Executed evidence and limits

The extraction passed the actual upstream C API consumer, 28 corpus rows with
172 operations, 10,213 convergence cases, and 18 guard-page cases. Release testing
used GCC 16.2.1 on x86_64 Linux. ASan/UBSan runs of corpus, convergence and guard
pages passed in the existing Debian qualification container with GCC 14.2.0.
The initial host sanitizer build could not link missing libasan/libubsan runtimes;
the isolated existing container resolved that environment limitation.

The PHP 8.3 laboratory image has no enabled FFI extension. No native module was
installed and no PHP payment-detection E2E was claimed for this candidate.
A small PHP extension exposing only the two byte operations is a candidate for
future integration; FFI would add configuration and pointer-management requirements.
Retaining the pure-PHP fallback would retain its unresolved provenance and timing
limitations. No fallback was silently replaced.

## Secret-data limitation

PHP 8.3 OPcache bytecode confirms branches on `gmp_testbit` results in the current
X25519 ladder. Its scalar comes from the private view key. Edwards wNAF processing
also branches and indexes tables using secret-derived scalars, including values
used for the address view public key and Janus calculations. GMP operations on
hash-derived scalars and field values do not carry a constant-time guarantee.
The previous comments treating this path as only public data were corrected.

Replacing Montgomery alone removes only that portion of the variable-time path.
It does not establish constant-time behavior of the scanner, erase all PHP/GMP
copies, or transfer upstream protocol audits to this extraction. No attack
exploitability, key-recovery demonstration, or complete timing audit was performed.
The candidate remains experimental and is not approved for production funds.

## Next decision

Resolve the X25519 source classification or replace it from a documented permissive
source with retained notices and a verified PHP consumer. Keep the already identified
BSD/CC0 notices regardless. If no suitable permissive path survives review, adopt
and document the required component license instead of advertising MIT-only.
Native integration requires its own regression proof, real view-key payment E2E,
adverse inputs, memory/FFI checks and a separate review of remaining secret operations.

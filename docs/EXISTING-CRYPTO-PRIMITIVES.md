# Existing cryptographic primitives and distribution review

Reviewed on 2026-10-10. This inventory selects established upstream candidates
and records their licensing boundaries. It does not integrate a native backend,
resolve every historical port's copyright classification, or certify a release.
The user chose existing primitives with their original licenses; carrot25519 is
not selected. Its earlier extraction remains a laboratory assessment only.

## Scope and verified references

The scope is legacy and Carrot view-key receipt detection, address/subaddress
handling and amount commitments. FCMP++ spend proofs, signing, wallet storage,
Polyseed and blockchain consensus are outside this detector. A view key has no
spending authority but its confidentiality still matters.

- Monero beta 3.1: `b13ab0cabadeb301b2ce5282b077945e9ab3a7ba`.
- Its mx25519 submodule: `420ccc2f5012ee1f8e02c1976e89620e1b0959f6`.
- monerophp comparison baseline: `1ced7fb4b785a0d7d50ebb1bdbd6682f803c73bb`.
- kornrunner/php-keccak comparison baseline: `a166c2eb859a21089a6e004949d35b5f9dd0687b`.
- Laboratory: PHP 8.3.35, GMP 6.3.0, BCMath extension 8.3.35, libsodium 1.0.18,
  FFI not enabled. This inventory is not a migration to another PHP version.

Source diffs, upstream hashes and runtime capabilities are recorded under
`runtime/primitives-review-20261010` in the parent workspace. Existing binaries,
containers and source checkouts were preserved.

## Complete detector map

| Operation | Existing source to reuse | License and boundary |
| --- | --- | --- |
| Unclamped Montgomery ECDH and basepoint multiplication | mx25519 `mx25519_scmul_key_unclamped` / `mx25519_scmul_base_unclamped` at the submodule pin | LGPLv3, tevador; preserve its source and library identity. Standard sodium scalar clamping is incompatible. |
| Edwards multiplication, basepoint, addition/subtraction, G/H/T commitments | Monero `src/crypto/crypto-ops.c`, `crypto-ops-data.c`, `crypto-ops.h` | BSD-3 notices for Monero and CryptoNote developers; use operations suitable for secret scalars, not convenient vartime variants. |
| Scalar reduction and addition | Monero `sc_reduce`, `sc_reduce32`, `sc_add` and related functions | Same source notices; preserves Monero's scalar representation and modulus. |
| Canonical point, identity and subgroup checks | Monero decoding/group operations plus explicit wrapper acceptance rules | Keep the detector's stricter canonicality and non-identity requirements. The upstream subgroup helper alone is not a drop-in replacement. |
| Edwards-to-Montgomery conversion | Monero `ge_p3_to_x25519` and applicable field routines | Preserve validation, zero/degenerate behavior and canonical byte contracts. |
| BLAKE2b with personalization and 3/8/16/32/64-byte digests | Monero `blake2b_monero`, `src/crypto/blake2b.c/.h` | BSD-3 tevador plus retained Argon2/CC0 provenance. Does not require a new hash implementation. |
| BLAKE2b key handling and scratch clearing | Same BLAKE2b source and epee `memwipe.c/.h` | Preserve Monero and Bitcoin Core notices and platform dependencies. Do not replace clearing behavior casually. |
| Keccak-256 legacy hashes and checksums | Existing kornrunner/php-keccak snapshot | MIT; retain copyright and document its known local delta. SHA3-256 is not interchangeable. Native Monero Keccak remains a separate provenance question. |
| Monero block Base58 and varints | Existing monerophp snapshot | MIT notices; retain the known Base58 corrections and namespace contracts. Bitcoin Base58 is not an interchangeable format. |
| Transcripts, contexts, masks, output parsing and Janus orchestration | Existing PHP protocol adaptation and upstream Carrot reference | Keep applicable Monero BSD notices. These are protocol code, not a reason to create another curve library. |
| Integer amounts, invoice accounting and encoding | Installed GMP and BCMath plus native PHP | Runtime libraries have their own licenses; using installed extensions differs from shipping their binaries. |

Monero source reference:
https://github.com/seraphis-migration/monero/tree/b13ab0cabadeb301b2ce5282b077945e9ab3a7ba/src/crypto
mx25519 reference:
https://github.com/tevador/mx25519/tree/420ccc2f5012ee1f8e02c1976e89620e1b0959f6

## Why existing PHP Sodium is insufficient

The installed PHP API exposes Montgomery `scalarmult`, generichash and Ristretto
functions, but not the Edwards noclamp/point-validation functions needed here.
Availability in the C library does not imply availability in PHP.
Montgomery scalar clamping changes the Carrot result. PHP generichash does not
expose the Monero personalization parameter or the required short digest lengths;
truncating a longer BLAKE2b digest produces a different construction.

The C Edwards API is a possible alternative, not the selected drop-in backend.
Its point acceptance and scalar-zero behavior need contract tests. Official Sodium
documentation warns that `is_valid_point` accepted certain mixed-order points in
versions through 1.0.20. The installed 1.0.18 is inside that range. Do not rely on
that helper alone and do not replace Edwards points with Ristretto, which changes
this protocol. Source:
https://doc.libsodium.org/advanced/point-arithmetic

## Source-specific licensing findings

Monero's root BSD label is not enough to classify every file:

- `crypto-ops.c`: Monero 2014-2026 and CryptoNote developers 2012-2013.
- `crypto-ops-data.c`, `crypto-ops.h`, `hash.c`: Monero 2014-2024 and CryptoNote
  developers 2012-2013. Ref10 ancestry does not erase these notices.
- `generators.cpp`: Monero 2022-2026. Fixed H/T constants do not require shipping
  the entire generator implementation or adding runtime hash-to-point code.
- `blake2b.c/.h`: tevador 2018-2019, with Argon2/CC0 attribution. Preserve the
  complete notices already recorded in the package.
- `memwipe.c`: Monero 2017-2024 plus Bitcoin Core developers 2009-2015;
  `memwipe.h`: Monero 2017-2026. Retain each file's complete notices and trace any
  inherited grants before bundling it.
- `warnings.h` includes Boost preprocessor headers. A native build must record
  its Boost dependency and BSL-1.0 notices where applicable.
- `crypto-ops.c` uses `crypto_verify_32` from libsodium. If bundled or linked into
  a distributed native artifact, record the ISC library and selected file notices.
- The pinned Monero `keccak.c/.h` identify Markku-Juhani O. Saarinen and a date,
  but provide no explicit local grant. Do not infer MIT from a later similar repo
  or assume the root BSD license settles this. Keep the traced MIT PHP Keccak
  until a native replacement's source/license is established.

The source comparison now establishes a concrete MIT legacy baseline:
`Cryptonote`, `Varint` and `ed25519` differ only in blank lines. `base58` adds
explicit invalid-alphabet rejection and fixes the full-block loop bound. `Keccak`
adds provenance comments and changes the 32-bit final-byte padding cast to `ord()`.
These are observed deltas, not proof of the original copying date. Existing
copyrights and complete MIT texts remain distributed. See `ATTRIBUTION.md`.

## Runtime and alternative library licenses

- libsodium: ISC at the project root; selected source files may have additional
  retained upstream notices. https://github.com/jedisct1/libsodium/blob/master/LICENSE
- GMP 6.3.0: choice of LGPLv3 or GPLv2, with later-version options; the LGPL route
  is available. https://gmplib.org/manual/Copying
- PHP 8.3 bindings/runtime: PHP License 3.01 for the examined sodium binding.
  Do not project current PHP master licensing onto older sources. Calling an
  installed extension does not mean copying its implementation.
- BCMath's PHP 8.3 libbcmath sources have LGPL version 2-or-later notices and
  distribute LGPL2.1 text; distinguish these from the PHP extension's own license.
  https://github.com/php/php-src/blob/php-8.3.35/ext/bcmath/libbcmath/LICENSE
- A separate BLAKE2 reference offers CC0/OpenSSL/Apache alternatives, but replacing
  the existing Monero implementation adds another compatibility and pinning task.
  It is not selected simply to obtain a different license.

Installing or calling these dependencies is not equivalent to distributing a
runtime image that contains them. A published image needs a separate bill of
materials covering its actual OS/runtime libraries. This review does not certify
all packages inside laboratory images or upstream Monero release binaries.

## Recommended integration boundary

A small independently written PHP extension should wrap the exact existing native
primitive files, keeping transcripts, scan checkpoints, receipt accounting and
settlement in PHP. No wallet library, wallet RPC, WordPress bootstrap, spend-proof
library or carrot25519 is needed for that boundary.

Prefer keeping mx25519 as a separately replaceable shared library, while retaining
its GPL/LGPL notices and corresponding-source availability. This simplifies a
compliance route; dynamic linkage is not an exemption. A static build is possible
but needs a documented recombination/relinking route. Copying an existing PHP
binding also copies its license obligations; a new wrapper is glue, not a new
cryptographic implementation.

The native boundary must accept and return byte strings with explicit lengths.
Mapping existing PHP affine-array interfaces to native compressed points requires
consumer work; it is not an automatic backend toggle. Preserve zero-scalar and
identity behavior, canonicality, subgroup rejection, all-zero ECDH rejection,
Monero scalar-bit semantics, Janus, commitments and payment IDs. Apply the mapping
to every affected legacy and Carrot path, rather than claiming complete coverage
while retaining secret-dependent GMP arithmetic in another path.

## Distribution obligations

MIT/BSD/ISC source: retain applicable copyright, permission, conditions and
disclaimers. BSD binary distributions must reproduce their notices in the
accompanying documentation/materials. Credits alone do not replace legal text.

LGPLv3 mx25519: retain LGPLv3 and incorporated GPLv3 text, copyrights and modification
notices. For distributed binaries, supply the required corresponding source and
build information through the selected compliance route. Permit replacement or
relinking with a compatible modified library, and do not prohibit modification or
reverse engineering to debug those modifications. A statically linked extension
needs the application code/source or objects and instructions required for the
recombination route; shipping only its binary is insufficient. Distribution of
test executables or container images still counts as distribution.

The root MIT license can continue to cover original application code when the
composition permits it; retaining LGPL text does not automatically make every
independent file GPL. Conversely, changing an ambiguous PHP port's label to LGPL
is not evidence that its provenance and all combined-work obligations are resolved.
Sources: sections 3-4 of the exact mx25519 license,
https://github.com/tevador/mx25519/blob/420ccc2f5012ee1f8e02c1976e89620e1b0959f6/LICENSE

Both reference texts are now recorded in `licenses/`. They remain informational
until an implementation and its actual distribution route are selected.

## Unclosed items and required validation

The recovered history identifies the original PHP Montgomery port and the
integration of the Edwards prototype. The PHP Montgomery file still carries
an unresolved licensing classification. See [the provenance record](CRYPTO-PROVENANCE.md)
for the original commits and the distinction between the historical and
deployed upstream pins.

Before shipping a backend: pin its complete included/linked source graph, retain
all notices, choose shared/static distribution terms and corresponding-source
handling, and prove argument/memory handling and byte equivalence. Then execute
real PHP view-key payment E2E with MariaDB, batch/split payments, reorg, recovery,
adverse points/scalars, timeouts and concurrency. Upstream audit/review claims do
not automatically cover new wrappers, byte conversions or packaging.

No executable backend was changed in this review. Native backend implementation,
its payment E2E and final artifact compliance remain pending. This is a scoped
technical licensing review, not a guarantee that no copyright issue can arise.

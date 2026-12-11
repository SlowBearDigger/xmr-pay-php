# XMRPay PHP

XMRPay checks incoming Monero payments in PHP. Watch checkout derives each invoice subaddress from a classic Monero account’s primary address, private view key and subaddress index. The store scans for receipts locally using a node you run or trust. Checkout runs without wallet RPC.

**0.3.0-alpha1** · [WooCommerce Watch](docs/TESTING.md#woocommerce-watch) · [CARROT revisions](docs/CARROT-BETA3.md)

## Use the alpha

The Linux x86-64 kit includes the native receiver for PHP 7.4 and 8.0–8.5 (NTS). [Load the module and check a stagenet payment](docs/TESTING.md).

With the module loaded, run the offline CARROT check from the repo root.

```sh
php tests/carrot-scan.test.php
```

A passing run ends with `39 passed, 0 failed`.

## How the receiver reads a payment

The scanner takes the invoice address and private view key. Its PHP extension handles the curve operations for classic and CARROT outputs.

### Classic mainnet

The sender publishes a one-time key for each output. To recognize output `i` (counting from zero), the receiver combines the private view key `a` with the transaction public key `R`. It tries the additional key for that output when one is present.

```math
\begin{aligned}
d &= 8aR \\
s &= H_s(\mathrm{enc}(d) \parallel \mathrm{varint}(i)) \\
P &= B + sG
\end{aligned}
```

`enc` encodes the point as 32 bytes, `∥` joins byte strings, and `H_s` hashes them to a scalar. `G` is the base point. If the calculated `P` equals the output key, the output matches the invoice subaddress whose public spend key is `B`.

For a compact RingCT amount, the receiver hashes the six ASCII bytes `amount` followed by the 32-byte little-endian encoding of `s` with Keccak-256. It XORs the first eight hash bytes with the encrypted amount and reads the result as an unsigned little-endian integer. [Classic scanner](src/Scanner.php) · [Monero’s RingCT decoder](https://github.com/monero-project/monero/blob/v0.18.5.5/src/ringct/rctOps.cpp#L674-L685)

### FCMP++ and CARROT

On classic mainnet, a normal RingCT spend uses a CLSAG ring of 16 outputs for each input. FCMP++ would let the sender prove the spent output is among the eligible outputs on chain without naming it. On the experimental network the daemon verifies that proof. XMRPay reads the receiving side of the transaction using CARROT. [Mainnet rules](https://github.com/monero-project/monero/blob/v0.18.5.5/src/cryptonote_core/blockchain.cpp#L3272-L3335) · [Monero’s FCMP++ overview](https://www.getmonero.org/2024/04/27/fcmps.html)

For an external CARROT payment, the receiver combines the incoming view key with the output’s ephemeral public key using mx25519. A three-byte view tag lets it skip most foreign outputs. On a tag match, it derives two offsets, `g` and `t`, from the contextualized shared secret and the amount commitment. It removes them from the one-time key `K_o` using CARROT’s fixed points `G` and `T`.

```math
B = K_o - gG - tT
```

The recovered `B` must equal the public spend key of the address being watched. To decrypt the amount, the receiver XORs the ciphertext with an eight-byte mask. CARROT requests that digest length directly from Monero’s keyed BLAKE2b, using the contextualized secret as the key. The receiver also checks the Janus anchor under the selected revision’s rules. [Reference amount mask](https://github.com/jeffro256/monero/blob/b3b634b9c44e53ada5827f47fbc9f2a446704f8a/src/carrot_core/enote_utils.cpp#L497-L504)

Beta 3.1 is the CARROT default. The opt-in typed revision includes the payment type in the contextualized secret and was tested with signed transfers on a private HF18 chain. [CARROT scanner](src/Carrot/Scanner.php) · [Revisions and tests](docs/CARROT-BETA3.md)

### From an output to a paid invoice

For an ordinary confidential payment, both paths rebuild the amount commitment from the decoded amount `v` in atomic units, the blinding scalar `m`, and Monero’s fixed points `G` and `H`.

```math
C = mG + vH
```

The rebuilt commitment must equal the one in the transaction. For confirmed checkout, XMRPay counts each verified output once after its transaction unlock time and the required confirmations. The confirmed total excludes outputs flagged for a double spend. Watch checkout also applies the invoice’s [node agreement policy](docs/NODE-HEALTH.md#optional-two-of-three-watch-fallback) when multiple nodes are configured. Two qualifying outputs of 0.01 and 0.02 XMR cover a 0.03 XMR invoice.

[License](LICENSE) · [Third-party notices](NOTICE)

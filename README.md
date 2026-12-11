# XMRPay PHP

XMRPay checks incoming Monero payments in PHP. It needs your primary address, private view key and a node you run or trust. Checkout runs without wallet RPC.

**0.3.0-alpha1** · [WooCommerce Watch](docs/TESTING.md#woocommerce-watch) · [CARROT revisions](docs/CARROT-BETA3.md)

## Use the alpha

The Linux x86-64 kit includes the native receiver for PHP 7.4 and 8.0–8.5 (NTS). [Load the module and check a stagenet payment](docs/TESTING.md).

With the module loaded, run the offline CARROT check from the repo root.

```sh
php tests/carrot-scan.test.php
```

A passing run ends with `39 passed, 0 failed`.

## How the receiver reads a payment

Each invoice gets a subaddress. XMRPay reads blocks from the node and scans them locally. The PHP extension handles the curve operations for both output formats.

### Classic mainnet

The sender publishes a one-time key for each output. To recognize output `i`, the receiver combines the private view key `a` with the transaction public key `R`. It tries the additional key for that output when one is present.

```math
\begin{aligned}
d &= 8aR \\
s &= H_s(\mathrm{enc}(d) \parallel \mathrm{varint}(i)) \\
P &= B + sG
\end{aligned}
```

`enc` encodes the point as 32 bytes, `∥` joins byte strings, and `H_s` hashes them to a scalar. `G` is the base point. If the calculated `P` equals the output key, the payment belongs to the invoice with public spend key `B`.

For a modern RingCT output, the receiver XORs the encrypted amount with the first eight bytes of `Keccak-256("amount" || s)` and reads the result as a little-endian integer. [Classic scanner](src/Scanner.php)

### FCMP++ and CARROT

On classic mainnet, CLSAG hides the spent output in a ring of 16. FCMP++ would let the sender prove membership across the eligible outputs on chain. The daemon verifies that proof. The part XMRPay needs for an incoming payment is CARROT, which changes how the recipient reads each new output. [Mainnet rules](https://github.com/monero-project/monero/blob/v0.18.5.5/src/hardforks/hardforks.cpp) · [Monero’s FCMP++ overview](https://www.getmonero.org/2024/04/27/fcmps.html)

For an external CARROT payment, the receiver combines the incoming view key with the output’s ephemeral public key using mx25519. A three-byte view tag lets it skip most foreign outputs. On a tag match, it derives two offsets, `g` and `t`, from the contextualized shared secret and the amount commitment. It removes them from the one-time key `K_o` using CARROT’s fixed points `G` and `T`.

```math
B = K_o - gG - tT
```

The recovered `B` must match a watched invoice. The receiver decrypts the amount and checks the CARROT anchor to verify the address binding. Beta 3.1 is the default. The opt-in typed revision binds the payment type when deriving the contextualized secret and was tested on a private HF18 chain. [CARROT scanner](src/Carrot/Scanner.php) · [Revisions and tests](docs/CARROT-BETA3.md)

### From an output to a paid invoice

Both paths rebuild the amount commitment from the decoded amount `v` in atomic units, the blinding scalar `m`, and Monero’s fixed points `G` and `H`.

```math
C = mG + vH
```

Only a match with the commitment recorded in the transaction verifies that amount. For confirmed checkout, the invoice counts eligible, unlocked outputs after the required confirmations. For example, a 0.03 XMR invoice can be covered by two outputs worth 0.01 and 0.02 XMR.

[License](LICENSE) · [Third-party notices](NOTICE)

# XMRPay PHP alpha

XMRPay checks incoming Monero payments in PHP. It needs your primary address, private view key and a node you run or trust. Checkout runs without wallet RPC.

Each invoice gets a subaddress. XMRPay reads blocks from the node and uses the view key locally to find outputs sent to that subaddress. It decodes each amount, checks it against the commitment in the transaction and adds up the confirmed, unlocked outputs. Two smaller payments can cover the same invoice.

## Mainnet, FCMP++ and CARROT

On mainnet today, Monero uses CLSAG ring signatures to hide which output a sender spends among 16 possible outputs. RingCT hides the amounts. FCMP++ would let a sender prove they are spending one of the eligible outputs on the chain without revealing which one. The daemon verifies the proof. [Mainnet rules](https://github.com/monero-project/monero/blob/v0.18.5.5/src/hardforks/hardforks.cpp) · [Monero’s FCMP++ overview](https://www.getmonero.org/2024/04/27/fcmps.html)

CARROT changes the receiving side. It defines how a sender constructs an output and how the recipient recognizes it and recovers the amount. This alpha keeps the classic scanner and adds a CARROT receiver backed by a PHP extension using Monero’s curve routines and mx25519. Both paths feed the same invoice checks. Beta 3.1 is the default for experimental CARROT payments. The newer typed revision is opt-in and was tested with signed payments on a private HF18 chain. [Receiver revisions and tests](docs/CARROT-BETA3.md)

## Use the alpha

[Load the receiver and check a stagenet payment](docs/TESTING.md). For a store, install the [WooCommerce plugin](docs/TESTING.md#woocommerce-watch) from the release ZIP.

To check CARROT offline, run this from the repo root with the native module loaded.

```sh
php tests/carrot-scan.test.php
```

A passing run ends with `39 passed, 0 failed`.

[License](LICENSE) · [Third-party notices](NOTICE)

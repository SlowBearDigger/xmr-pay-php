# XMRPay PHP alpha

XMRPay checks incoming Monero payments using your primary address, private view key and a node you run or trust. It runs in PHP without wallet RPC.

[Load the receiver and check a stagenet payment](docs/TESTING.md). For a store, install the [WooCommerce plugin](docs/TESTING.md#woocommerce-watch) from the release ZIP.

To check the CARROT receiver offline, run this from the repo root with the native module loaded.

```sh
php tests/carrot-scan.test.php
```

A passing run ends with `39 passed, 0 failed`.

[License](LICENSE) · [Third-party notices](NOTICE)

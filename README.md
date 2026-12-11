# XMRPay PHP alpha

XMRPay checks incoming Monero payments in PHP using your primary address, your private view key and a node you run or trust. The checkout doesn’t need wallet RPC.

I’d like a few people to [try a payment on stagenet](docs/TESTING.md) and compare the amount XMRPay sees with the amount in their wallet.

You can also check the CARROT receiver offline. With the native module loaded, run this from the repo root:

```sh
php tests/carrot-scan.test.php
```

You should get `39 passed, 0 failed`. If a check fails, [tell me which one](https://github.com/SlowBearDigger/xmr-pay-php/issues) and which PHP version you used.

[License](LICENSE) · [Third-party notices](NOTICE)

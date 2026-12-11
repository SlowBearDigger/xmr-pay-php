# XMRPay PHP · 0.3.0-alpha1

A watch-only Monero payment engine for PHP. Give it a primary address, its private view key and a daemon you operate or trust. It checks incoming payments without a spend key or wallet RPC.

## Try the alpha

I’d like you to try it with a disposable stagenet wallet. The [testing guide](docs/TESTING.md) walks you through loading the native module, checking the experimental CARROT receiver offline and verifying one classic stagenet payment.

With the module enabled, run this from the repository root:

```sh
php tests/carrot-scan.test.php
```

Expect `39 passed, 0 failed`. If your result differs, please [report the step and PHP version](https://github.com/SlowBearDigger/xmr-pay-php/issues). Keep wallet keys and node credentials private.

[License](LICENSE) · [Third-party notices](NOTICE)

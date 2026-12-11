# Test the native alpha

The kit includes Linux x86-64 non-thread-safe modules for PHP 7.4 and 8.0–8.5. Use glibc, GNU tar and coreutils, unzip, PHP GMP, BCMath and mbstring, and the system library `libsodium.so.23`. Digest-authenticated nodes also need PHP cURL.

## 1. Load the receiver

Download the native tarball and `SHA256SUMS` from the alpha release into an empty directory. Open a shell there and use it for the rest of the test.

```sh
set -eu
sha256sum -c SHA256SUMS
tar -xzf xmrpay-php-0.3.0-alpha1-linux-x86_64.tar.gz
cd distribution
sha256sum -c SHA256SUMS
unzip -q sources/xmr-pay-php.zip
abi=$(php -r 'echo PHP_MAJOR_VERSION, ".", PHP_MINOR_VERSION;')
php -r 'exit(PHP_INT_SIZE === 8 && !PHP_ZTS ? 0 : 1);'
module="$PWD/modules/$abi/xmrpay_receiver.so"
test -f "$module"
export LD_LIBRARY_PATH="$PWD${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
php -d "extension=$module" --ri xmrpay_receiver
```

Look for `OK` from sha256sum and `xmrpay_receiver` from PHP.

## 2. Check CARROT offline

```sh
php -d "extension=$module" xmr-pay-php/tests/carrot-beta3.test.php
php -d "extension=$module" xmr-pay-php/tests/carrot-scan.test.php
```

Expect `ALL GREEN` and `39 passed, 0 failed`. The tests cover beta 3.1 and the opt-in typed receiver. They include a receipt that only the matching revision should recognize.

## 3. Check a classic stagenet payment

Create a fresh subaddress in your stagenet wallet. Save the JSON below at `$HOME/private/xmrpay-test-invoice.json` (mode `0600`). Fill in your node URL, subaddress and wallet view key. For `birthday`, use the daemon’s current height minus one, before you send the payment.

```json
{
  "nodes": ["http://127.0.0.1:38081"],
  "network": "stagenet",
  "address": "YOUR_TEST_SUBADDRESS",
  "view_key": "YOUR_TEST_PRIVATE_VIEW_KEY",
  "birthday": 123456,
  "expected_xmr": "0.001",
  "min_confirmations": 2
}
```

```sh
php -d "extension=$module" xmr-pay-php/examples/check-invoice.php < "$HOME/private/xmrpay-test-invoice.json"
```

Run it once before paying. You should see `payment.paid` set to `false`. Send 0.001 test XMR from another wallet. After two confirmations, run it again. Once the payment is unlocked and the scan finishes, look for `payment.paid` set to `true` and a shortfall of zero.

If you get `scan_incomplete`, check `scanned_to` before treating the displayed shortfall as money owed. This example reads up to 30 blocks and can time out on a slow node. For longer scans, the [adapter saves its progress](EXPERIMENTAL-PAYMENTS.md).

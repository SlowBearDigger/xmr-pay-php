# Test the native alpha

The kit includes Linux x86-64 non-thread-safe modules for PHP 7.4 and 8.0–8.5. Use glibc, GNU tar and coreutils, unzip, PHP GMP, BCMath and mbstring, and the system library `libsodium.so.23`. Digest-authenticated nodes also need PHP cURL.

## 1. Load the receiver

Download the native tarball and `SHA256SUMS` from the alpha release into an empty directory. Run these commands there in the same shell.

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

Both checksum checks should report `OK`. PHP should print `xmrpay_receiver`.

## 2. Check CARROT offline

```sh
php -d "extension=$module" xmr-pay-php/tests/carrot-beta3.test.php
php -d "extension=$module" xmr-pay-php/tests/carrot-scan.test.php
```

Expect `ALL GREEN` and `39 passed, 0 failed`. These fixed inputs exercise beta 3.1 and the opt-in typed receiver, including rejection of a receipt under the wrong revision. A live CARROT payment needs a wallet and daemon for the same experimental revision.

## 3. Check a classic stagenet payment

Create a fresh receiving subaddress in a disposable stagenet wallet. Before paying, record the stagenet daemon's chain height. Save this JSON outside the web root at `$HOME/private/xmrpay-test-invoice.json` with permissions `0600`. Replace the example values with your trusted stagenet node, the receiving subaddress, its wallet's private view key and the current chain height minus one.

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

Run it before paying. Expect `payment.paid` to be `false`. Send 0.001 test XMR once from a separate wallet. Run the same command again after two confirmations. A complete scan of the unlocked payment should return `payment.paid: true` and zero shortfall. Compare the amount with the receiving wallet.

The example reads up to 30 blocks per call and has a time budget. A slow node can produce `scan_incomplete` even when the wallet shows the payment. Keep the original address, payment and birthday. The [adapter guide](EXPERIMENTAL-PAYMENTS.md) covers persistent checkpoints for longer scans.

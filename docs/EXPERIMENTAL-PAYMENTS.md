# Installing and operating the native receiver alpha

Use the alpha in an isolated application or staging copy. The kit records the exact engine and adapter-core commits in `distribution/SOURCE-REVISIONS`. Install both source archives from that kit. Keep the original wallet backup and the invoice-to-subaddress mapping under merchant control. The incoming view key can identify receipts. Only the wallet holds the keys needed to spend them.

## Install the matching pair

The Linux x86-64 kit contains PHP modules for 7.4 and 8.0 through 8.5, the shared mx25519 library, notices and both application source archives. Check the outer archive against the checksum for the intended build. In the extracted directory, verify the files and unpack the pair:

```sh
cd distribution
sha256sum -c SHA256SUMS
unzip -q sources/xmr-pay-php.zip
unzip -q sources/xmr-pay-adapter-core.zip
```

Enable `xmrpay_receiver` for the application's exact PHP ABI, with its matching shared library available to the loader. PHP must be 64-bit and have GMP, BCMath and mbstring. Digest-authenticated nodes also require cURL. Check both the web worker and the scheduled scanner if they use different PHP configurations. Verify the CLI installation with `php --ri xmrpay_receiver`. For a source build, follow the [native build instructions](../native/README.md).

For a standalone scanner, load `xmr-pay-php/autoload.php`. For a Composer test application, put the following `composer.json` next to the two unpacked directories. Explicit local versions keep both packages on the same alpha.

```json
{
  "repositories": [
    {"type": "path", "url": "./xmr-pay-php", "options": {"symlink": false, "versions": {"slowbeardigger/xmr-pay": "0.3.0-alpha1"}}},
    {"type": "path", "url": "./xmr-pay-adapter-core", "options": {"symlink": false, "versions": {"slowbeardigger/xmr-pay-adapter-core": "0.3.0-alpha1"}}}
  ],
  "require": {
    "slowbeardigger/xmr-pay": "0.3.0-alpha1",
    "slowbeardigger/xmr-pay-adapter-core": "0.3.0-alpha1"
  }
}
```

Run `composer install` and `composer check-platform-reqs`, then load `vendor/autoload.php`. Keep the application's lockfile with its deployment. A normal install of the published v0.2.0 package uses the standard PHP engine.

## Before displaying a payment address

1. Configure the merchant's **primary** address and matching private view key on the intended network. Confirm that the node reports that network and is synchronized. Keep secrets on the server.
2. Compare the checkout's first invoice subaddress with the merchant wallet at the same account and minor index. Save the issued address, index, amount, network, receiver revision and starting height before showing the QR code. Give every order a distinct minor index from 1 through 4294967295, including across stores that share a wallet. Retain the highest issued index so a restored wallet can search far enough to find those payments.
3. On an upgrade, retain pending orders, original quotes, receipts, checkpoints, and fulfillment state. Check the oldest pending invoice and a previously paid order after restart. Keep a pending invoice on its original wallet and protocol. A fresh chain or protocol test needs a separate dataset.

An `address-mismatch` scan status means the current wallet and order index no longer derive the stored invoice address. Pause fulfillment, compare the saved address and index against the issuing wallet and restore the original configuration. Resume from the saved checkpoint; keep the address originally shown to the buyer. Historical single-order records without a stored address depend on the original wallet and index mapping.

If a buyer reports payment while an order stays pending, check its saved address, output amount, confirmations, lock state, node health and last completed scan height against the merchant wallet. Resume from the saved checkpoint after service is restored. Asking the buyer to pay again can cause a duplicate payment. Use atomic output claims and idempotent delivery when replaying orders. See [recovery](NATIVE-RECOVERY.md).

If an older checkout issued an address with a mismatched key, network or reused index, pause issuance for that wallet. Preserve the actual address or QR shown to the buyer, transaction ID, output index, original order mapping, configuration and wallet backup privately. Compare the issued destination with the wallet's address for that index. If they differ, changing the checkout configuration only affects future addresses. Resolve any existing transaction with the wallet owner before asking for another payment or assigning it to an order. A transaction ID alone cannot identify the right order when two orders shared an address.

The release migration test used the published engine v0.2.0 and adapter-core v0.2.1 on a private classic chain. A partially paid invoice retained its subaddress and checkpoint through the switch. A confirmed top-up settled it, and polling again after rollback produced one delivery. This rollback evidence applies to classic invoices. Keep CARROT invoices on a receiver that supports their revision until they are reconciled.

## Choosing how many nodes confirm a Watch invoice

By default every configured node must answer and agree. To tolerate one unreachable endpoint, configure exactly three trusted nodes and enable **Watch node fallback** before issuing the invoice. For an adapter integration, set the boolean `two_of_three_fallback` on both the gateway configuration and the new invoice record. Choose independently operated nodes. Different URLs can still lead to one provider.

| With three configured nodes | Default | Fallback enabled for this invoice |
| --- | --- | --- |
| All three agree on a qualifying mined payment | May settle | May settle |
| Two agree and the third cannot connect | Wait | May settle |
| Only one answers, or any node supplies conflicting or invalid evidence | Wait | Wait |
| Payment appears only in the mempool | Wait | Wait |

Earlier invoices keep their original policy. Disabling fallback restores unanimity for pending invoices. A change in the pair of witnesses can require a rescan from the invoice's original height. Keep the issued address and payment reference while the scan catches up. See the [node agreement and recovery rules](NODE-HEALTH.md#optional-two-of-three-watch-fallback).

## Payment contract

Amounts are decimal strings in atomic units. One XMR is `1000000000000` atomic
units. Use `xmr_to_pico_exact()` for invoice prices and `pico_to_string()` for
display. The older `xmr_to_pico()`, `fmt()` and fiat conversion helpers retain
their floating-point behavior for compatibility; they are not the exact-price
entry point. The exact converter rejects floats, scientific notation, signs,
whitespace, locale commas and more than 12 fractional digits.

| Situation | XMRPay status | Paid? | Amount information |
| --- | --- | --- | --- |
| Nothing received | `pending` | No | Full shortfall |
| Some funds, still short | `partial` | No | Exact shortfall |
| Enough funds awaiting confirmation | `mempool` | No | Pending amount |
| Enough funds still locked | `locked` | No | Locked amount |
| Confirmed exact amount | `paid` | Yes | Zero excess |
| Confirmed excess | `paid` | Yes | `overpaid_pico` contains excess |
| Partial payment plus confirmed top-up | `paid` | Yes | Sum across outputs |
| Invalid invoice amount | `invalid` | No | No settlement |

`partial` is the existing aggregation status for an underpayment. A confirmed
overpayment remains `paid`, with its excess reported separately. `mempool` is the
existing aggregation label for pending funds, including mined receipts that lack
enough confirmations. These labels remain compatible with current adapters.

Only confirmed, unlocked, committed amounts count as received. A Carrot receipt
must also have successful Janus verification. Double-spend observations remain
pending. Repeated scans deduplicate outputs; two outputs in one transaction must
remain two distinct receipts. Never accept receipt arrays supplied by a customer.

## Scan, aggregate and persist

Use `verify_payments()` for a transaction or `scan_all()` for a bounded block
window. The singular APIs return only the first match. Persist scan-derived
receipts and checkpoint progress together; refresh confirmations before
recalculating an invoice. The adapter owns durable storage, concurrency and
idempotent fulfillment. A detected reorg requires removing detached receipts and
recalculating settlement, including a previously paid invoice. See
[Carrot checkpoint rules](CARROT-BETA3.md).

`examples/check-invoice.php` demonstrates a complete window of at most 30 blocks.
Supply a private JSON file containing `nodes`, `network`, `address`, `view_key`,
`birthday`, `expected_xmr` and `min_confirmations` through stdin. Its output never
contains the view key. If the window is incomplete it reports `scan_incomplete`
and disables settlement. This example performs no fulfillment or database writes;
older invoices need the persistent adapter flow.

Existing helpers for invoice states, claim-link expiry, tolerance, signatures,
refund handling and CSV safety remain in the engine and regression suite. A
refund still requires a buyer-provided return address and an external merchant
wallet. This receiver-only engine does not send refunds or automatically return
overpayments.

## Protocol and evidence

Classic payments and each CARROT revision have separate evidence. The published beta uses `d80596ad`. The typed receiver uses `b3b634b9` and was qualified with signed transfers on an isolated HF18 chain. The node validates consensus and spend proofs. See [qualification and limits](CARROT-BETA3.md).

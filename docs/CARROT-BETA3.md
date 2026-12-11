# CARROT receiver qualification

This native PHP extension edition is watch-only. The server needs the merchant's primary address, incoming view key, working [receiver installation](EXPERIMENTAL-PAYMENTS.md) and a trusted node on the selected network. The wallet and daemon used to generate signed test transactions are independent reference tools.

| Receiver | Reference | Where it was checked |
| --- | --- | --- |
| Default beta 3.1 | Published beta `d80596ad18110390b6ca97a77e29aba36f4644c9` | Signed private HF18 payments and readback of a funded public beta invoice |
| Typed, explicitly selected | Monero CARROT core `b3b634b9c44e53ada5827f47fbc9f2a446704f8a` | Signed payments on a fresh private HF18 chain with a locally adapted wallet and daemon |

The revisions derive different outputs. Keep the original receiver selected for each invoice. Use fresh checkpoints for a new test chain. Only the external incoming path is relevant to merchant invoices; internal wallet change must never be credited to an unrelated order. Consensus verification and transaction signing belong to the node and payer wallet. [Published beta](https://github.com/seraphis-migration/monero/releases/tag/v0.19.0.0-beta.3.1) · [Typed core](https://github.com/monero-project/monero/pull/9559)

## Integration

For accounting, use `verify_payments()` for every owned output of a transaction,
or `scan_all()` for a bounded block window. `detect_in_tx()`, `verify_payment()`
and `scan()` retain first-match results; they cannot account for a transaction
paying an invoice through several outputs.

```php
$result = $scanner->scan_all($invoiceAddress, $privateViewKey, $nextHeight, $tip - 1, [
    'tip' => $tip, // daemon height: number of blocks, not the last block index
    'max_blocks' => 30,
    'time_budget' => 8.0,
    'checkpoint' => $savedCheckpoint, // omit this option on the first scan
    'restore_height' => $invoiceBirthday,
]);
```

A checkpoint is `['height' => integer, 'hash' => lower-case 64-character hex]`.
The scanner rechecks the saved anchor and each acquired block header before
returning progress. Unknown or unreadable output formats stop progress, so they
are not silently skipped as foreign outputs. Node replies without block hashes
can return matches but do not produce a hash checkpoint.

Persist `matches`, `scanned_to` and `checkpoint` together. Deduplicate outputs by
their identity through `Util::summarize_payments()`; do not key an invoice ledger
only by transaction ID. A retry can return already observed outputs. Matches
from an incomplete block may be returned while `scanned_to` remains at the last
complete block, so retry that block.

If `reorg_detected` is true, discard the detached scan-derived invoice ledger
from `rescan_from`, roll back its settlement state and rescan from the invoice
birthday. If `checkpoint_error` is present, defer settlement and retry; do not
persist new progress or mark an invoice paid. The engine reports continuity
failure; the platform adapter owns database rollback and state changes. A
checkpoint hash alone does not establish consensus or finality.

## Controlled payment evidence

The official unmodified beta 3.1 daemon and wallet binaries ran on an isolated
regtest fakechain with HF18 active. The reference wallet sent two outputs to the
same invoice subaddress: 300,000,000,000 and 700,000,000,000 atomic units. PHP
returned both, verified commitment and Janus for each, and settled exactly
1,000,000,000,000 atomic units. A fresh PHP process reproduced the result.

After the payment block was replaced by a competing branch, the scanner rejected its saved checkpoint. A rescan and the reference wallet both returned zero.

On the typed chain, the local wallet/daemon revision `e1d89bb8b6b7ecbd542ab3d277ce5be25711129f` produced a signed payment to two invoice subaddresses. With wallet RPC stopped, the watch-only merchant verified 30,000,000,000 and 70,000,000,000 atomic units, settled and delivered each order once, and kept the unpaid control pending. The default beta receiver matched neither output. After a hard rescan, the recipient wallet spent both outputs, recovered the change and spent part of that change. The tested deployment was private HF18 regtest; a public typed network and mainnet activation are outside this result.

Run `composer test` from the source checkout with the receiver extension loaded. The release archive includes the two offline checks described in [Testing](TESTING.md).

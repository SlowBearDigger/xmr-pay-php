# Native batched payments

A single transaction can pay several invoice subaddresses. Previously Settler
reserved the whole txid after paying the first invoice, blocking another correctly
verified invoice. The native MariaDB E2E reproduced this with real Carrot transaction
`603180a9e155bdf984991486e88746a4aed98d2877d94971289a7b14e953b07f`:
0.03 XMR to invoice 1 and 0.07 XMR to invoice 2, but only invoice 1 was marked paid.

## Optional storage contract

`XmrPay\Adapter\OutputOrderStore` extends the unchanged `OrderStore` interface:

```php
public function isOutputSettled(array $receipt): bool;
public function markPaidFromOutputs(int $orderId, array $receipts, array $verdict): void;
```

Receipts contain `txid`, `output_index`, `out_key`, and `amount_atomic`. Gateway
selects deduplicated, positive confirmed outputs using the financial verdict's
commitment, Janus, double-spend, lock, and confirmation rules. Only those outputs
are claimed. The verdict's txid list names only these contributing transactions.

Claim all supplied outputs and persist paid status, the verdict, and fulfillment
intent atomically. Enforce independent uniqueness of `(txid, output_index)` and
`out_key` across the shared funds scope. A unique triple is insufficient: it would
permit the same key at another location. Recheck conflicts during the write and
roll back every claim on any collision or storage failure. A preflight read alone
cannot prevent races. Multi-transaction invoices must persist all contributing
outputs, rather than just those in their first transaction.

The public output-key identity follows
[Monero wallet2](https://github.com/monero-project/monero/blob/24272e4a3b2e812cc2a569d95b177ecef4b91e46/src/wallet/wallet2.cpp#L2651)
and the [official burning-bug report](https://web.getmonero.org/2018/09/25/a-post-mortum-of-the-burning-bug.html).
Cryptographic receipt verification remains unchanged.

`ArrayOrderStore` is the in-memory reference. The native MariaDB consumer uses
an output-claims table and a transaction grouping claims, paid status, the verdict,
and its financial event. The order's stored txid is a display reference, not a
unique whole-transaction claim. External fulfillment still needs idempotency or
a transactional outbox.

## Compatibility and migration

Old `OrderStore` implementations remain callable and conservatively reserve whole
transactions. They must implement the optional output contract to support batches.
Existing platform-specific stores are not silently migrated by this PHP change.

Never discard historical transaction claims or invent their output identities.
Backfill only from trustworthy receipt evidence; preserve opaque historical claims
as transaction-wide blocks. The reference stores retain this conservative behavior.
Production migrations must coordinate writers and constraints across the funds
scope. The laboratory scripts only create new disposable tables.

## Executed E2E

The consumer runs PHP with mysqli and real MariaDB, reading an isolated offline
HF18 beta 3.1 daemon over HTTP. It loads no WordPress and uses no wallet RPC.
A copied disposable sender wallet signs the fixture through native wallet CLI;
the detector receives only its view key and chain data.

Two funded invoices settle exactly once while an unfunded third remains pending.
Four concurrent callers and twenty replays preserve those events. SQL checks
reject reused locations, reused keys at different locations, and late conflicts
without retaining earlier attempted claims. A trigger rejecting invoice 2's paid
write rolls back its output claim; concurrent recovery then pays it once. Four
direct concurrent SQL claims produce one winner independently of the polling lock.

Regression checks also cover malformed identities, confirmed-only output selection,
partial-claim atomicity and legacy store compatibility. Full adapter suites pass on
PHP 7.4 and 8.3. Recovery and diagnostic campaigns pass with the new output store,
including real payments, persisted cursors and killed processes.

On the existing local laboratory:

```sh
python3 runtime/run-native-batch.py
# Reuse the already signed fixture and private chain:
python3 runtime/run-native-batch.py runtime/native-batch-20261009-181745
```

The driver needs the existing private chain/sender snapshot, native daemon and
wallet CLI binaries, invoice fixture and Podman PHP/MariaDB laboratory. It copies
the chain and sender before making a new fixture, preserving public stressnet
wallets. Results are stored under `runtime/native-batch-*`. Other applications must
validate their own output store and fulfillment integration end to end.

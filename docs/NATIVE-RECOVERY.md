# Native payment recovery

The experimental engine and adapter already resume durable scans. No WordPress
bootstrap, wallet RPC, or monero-rpc client library is required. The scanner reads
the compatible daemon over HTTP; the consuming PHP application owns order storage
and fulfillment.

## Store contract

Implement the existing adapter `OrderStore` interface against the application's
order database. `loadPending()` must reload saved progress on every new process.
`saveProgress()` must preserve the invoice quote and birthday while applying the
scanner patch, including `matches`, `scanned_to`, `scan_checkpoint`, `partial_block`,
`scan_complete`, and `received_pico`. Treat partial cursors as opaque engine data.
Never credit their provisional output matches as confirmed invoice receipts.

Serialize reconciliation before loading an order's pending state, using a
database-owned lock or an equivalent durable claim. Hold that protection through
progress writes and settlement. `isSettled()` is a preflight check, not a concurrency
guarantee. The legacy `markPaid()` must atomically claim the transaction, change the pending
order to paid, and persist fulfillment intent. A retry must not create a second
financial event. Store the supplied verdict to retain its transaction list, exact
received amount, and overpayment.

The laboratory consumer now implements the optional `OutputOrderStore` contract
for [batched payments](NATIVE-BATCH-PAYMENTS.md). It uses an InnoDB order table,
a connection-owned MariaDB `GET_LOCK`, independent unique output-location and
output-key claims, and a transaction around those claims, paid status, the verdict,
and its payment event counter. Killing PHP releases the connection
lock and rolls back uncommitted settlement. Committed progress remains available
to a new PHP process. External fulfillment such as email or shipping needs its
own idempotency mechanism or a transactional outbox; the SQL check does not prove
exactly-once effects in an external service.

Settler retains earlier verified receipts while scanning later blocks, recalculates
their confirmation depth, and rescans the checkpoint overlap. It only marks paid
after a complete verified horizon and enough confirmed funds. An interruption after
the progress write but before payment is recoverable. An interruption after the
payment commit must leave the order paid even if the caller received no response.

## Executed native E2E

The recovery campaign uses PHP 8.4, mysqli, MariaDB, and an isolated offline HF18
beta 3.1 daemon. Each invocation starts a fresh PHP consumer. It reuses actual
signed transactions and mines only on its private chain; no wallet RPC is started
or called. Its HTTP proxy forwards real daemon data and can pause transaction
acquisition to allow a process kill during scanning.

| Transaction | Owned outputs | Atomic amount |
| --- | ---: | ---: |
| `8ebbe0f96a80d63c24a2dc57c9da85326189bdf5c16db1de5f78ea13f696f24f` | 2 | 125000000000 |
| `8934e87a227391f03916872e2c3f764220b245d7db9550a25ae0552821bbf5ff` | 8 | 36000000 |

The first payment stays pending against a 0.125036 XMR invoice. Five ten-block
polls persist and recover its scan progress. The second payment remains pending
at one confirmation and completes payment at two, with exactly 125036000000 atomic
units and ten distinct owned outputs. A 0.125030 XMR quote records 6000000 atomic
units of overpayment in the persisted verdict.

The campaign kills consumers during transaction acquisition, before and after
progress writes, before settlement, inside the uncommitted SQL settlement, and
after its commit. After each settlement interruption, four callers concurrently
recover the same order, followed by twenty concurrent replays. Each order must
have exactly one persisted payment event. A separate output-cursor case persists
partial Carrot processing with zero credited receipts, kills PHP while fetching
its continuation, and recovers all eight owned outputs exactly once.

On the existing local laboratory, run:

```sh
python3 runtime/run-native-recovery.py
python3 runtime/run-native-diagnostics.py
```

These scripts require the existing private chain snapshot under
`runtime/nodewatch-e2e/output-resume-20261009-151857`, its matching invoice fixture,
the native daemon binary, and the existing Podman PHP and MariaDB laboratory.
They create isolated chain copies and new test tables, preserving prior data.
Despite the historical directory and container names, the consumer loads only
the native PHP autoloader. Results are written under `runtime/native-recovery-*`
and `runtime/native-diagnostics-*`.

The scanner's cooperative deadline and atomic handling of legacy or mixed
transactions still apply. These checks validate this laboratory storage consumer;
every application's OrderStore and fulfillment integration needs its own E2E.

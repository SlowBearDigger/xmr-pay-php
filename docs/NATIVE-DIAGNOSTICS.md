# Native PHP scan diagnostics

The experimental Carrot beta 3.1 engine and matching adapter work without WordPress,
wallet RPC, or the monero-rpc client library. They still require HTTP access to a
compatible Monero daemon for chain data. The portable bundle entry point is
`autoload.php`; the native edition requires GMP, BCMath, mbstring and the matching receiver extension.

In a batch poll, the overall report may say `ok` while an individual order reports `scan_status=node-disagreement`. Read the order's scan status, checkpoint and payment verdict before issuing goods. In a two-node test, the daemons reached the same height on different branches. The scanner stopped immediately before the first disputed block. Retrying after they agreed again credited the exact invoice once and retained the one-atom shortfall on the other order.

Every `Scanner::scan_all()` result includes these additive fields. `scan()` forwards
them alongside its first match and `found` flag.

| Field | Meaning |
| --- | --- |
| `scan_status` | Operational outcome of the requested scan range. |
| `scan_complete` | True only when that range is complete and its checkpoint is coherent. |
| `node_error` | Nullable safe diagnostic containing `code`, `node_index`, and redacted `url`. |

Statuses include `complete`, `incomplete`, `waiting-blocks`, `unavailable`,
`node-disagreement`, `node-policy-changed`, `budget-exhausted`, `reorg-detected`, `invalid-context`,
`unverifiable-outputs`, `inconsistent-data`, and `unverified-commitment`.
Acquisition failures retain valid earlier progress while leaving the scan incomplete. A `node-policy-changed` result with `rescan_required` invalidates pending observations. Resume from the original invoice height as described in [node agreement and recovery](NODE-HEALTH.md#optional-two-of-three-watch-fallback).

These fields do not authorize payment. A complete scan can find no funds, or funds
below the invoice amount. Gateway financial decisions still require verified receipts,
the complete scan horizon, exact amounts, and the configured confirmation depth.
The adapter never settles a result explicitly marked `scan_complete = false`.

Public scan ranges use inclusive block heights. The daemon's height is a block count;
the last mined height is that count minus one. Gateway and Settler request that last
height while retaining the actual count to calculate confirmations.

Settler also reports `invalid-amount` for an invalid invoice quote and
`waiting-birthday` when initializing an order's scan start. Per-order diagnostics are
available in `Settler::run()['orders']`; write failures return an error report.
Implementations of OrderStore must provide durable progress, concurrency protection,
atomic transaction claims, and idempotent fulfillment.

## Executed validation

The native consumer ran on PHP 8.4 with mysqli and MariaDB against a real private
HF18 beta 3.1 chain, without loading WordPress or calling wallet RPC. Transaction
`8934e87a227391f03916872e2c3f764220b245d7db9550a25ae0552821bbf5ff`
contained eight owned outputs totaling 36,000,000 atomic units. Four concurrent callers
and twenty polls produced exactly one persisted payment event.

Checks covered an unfunded subaddress, a one-pico shortfall, partial progress,
HTTP failure, unsupported output data, conflicting node evidence, deadline exhaustion,
checkpoint reorganization, and rejected SQL writes. Fault proxies forwarded actual
daemon data and injected the selected failure; rejected writes preserved stored state.
Engine and adapter suites passed on PHP 8.3; focused compatibility checks passed on
PHP 7.4 and 8.5.

This is an experimental beta 3.1 snapshot. Deadlines are cooperative: an individual
parse or cryptographic operation cannot be forcibly interrupted. Legacy or mixed
transactions remain atomic; output continuation applies to supported Carrot scans.

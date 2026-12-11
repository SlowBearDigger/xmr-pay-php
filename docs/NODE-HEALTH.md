# Operational node health

`Scanner::node_health()` reports every configured node through the existing daemon
HTTP transport. It exposes only typed, selected metadata and error codes, without
credentials or arbitrary daemon response fields.

```php
$scanner = new XmrPay\Scanner($nodes, 'mainnet', 5);
$health = $scanner->node_health();
```

The report contains `ready`, aggregate `status`, observation time, and per-node
height, target height, network, top block hash, synchronization flags, and status.
Heights are chain lengths, not the index of the last block. A target height of zero
is the daemon's synchronized sentinel.

Readiness requires all configured nodes to declare the expected network, a valid
nonzero height and head hash, synchronized state, no active synchronization lock,
and no configured offline mode. Their heights and head hashes must agree.
Incomplete health metadata is `unknown`; malformed metadata is `invalid-response`.
Transport failures and exhausted acquisition budgets remain visible per node.

An offline regtest may legitimately report synchronized while remaining offline.
Its `fakechain` network is also distinct from mainnet. Keep that private lab
offline; do not enable peer connections to change the displayed health status.

Use this report for monitoring. Payment scans separately verify their block and
transaction evidence under the agreement policy configured for the scanner.

## Minimum configured nodes

Pass `minimum_nodes` as the fourth `Scanner` constructor argument, or set the same
key in the shared adapter core's gateway configuration. It defaults to `1` for
existing installations and must be a positive integer. Configuration is rejected
before scanning if fewer distinct host/port authorities are available. Repeated
URLs, different paths or credentials on one authority, hostname case, trailing
DNS dots, and explicit default ports cannot increase this count.

```php
$scanner = new XmrPay\Scanner($nodes, 'mainnet', 5, 2);
```

By default every configured node must answer and agree during payment verification.
For two observations configure two trusted endpoints with `minimum_nodes` set
to `2`. Choose independent operators. DNS aliases and distinct ports can point
to the same infrastructure.

## Optional two-of-three Watch fallback

Configure exactly three distinct authorities and enable the sixth constructor
argument on the scanner used for confirmed Watch payments.

```php
$scanner = new XmrPay\Scanner($nodes, 'mainnet', 5, 3, XmrPay\Carrot\Scanner::BETA_3_1, true);
```

When one connection is unavailable, two responding nodes can verify the same
chain. The scan uses their common block at the lowest reported height and
requires all responding nodes to agree on the payment block and its transaction
evidence. If the third node responds with conflicting evidence, malformed data,
another network, or an HTTP or authentication error, the payment waits.
A connection lost or restored during verification requires a fresh pass.
The configured confirmation, commitment, amount and lock checks still apply.
Direct transaction proof lookups continue to require every endpoint.

Persist the full `checkpoint` and `partial_block` returned by the scanner. Their
opaque `watch_cohort` records which endpoints have observed every scan window.
When a different pair would need to take over, or when the policy changes, the
scanner returns `rescan_required`. Discard the invoice's pending observations and
cursors, then rescan from its original restore height before settlement. Keep the
original invoice, address, and amount.

Field semantics were checked against Monero beta 3.1 commit
`b13ab0cabadeb301b2ce5282b077945e9ab3a7ba`, `src/rpc/core_rpc_server.cpp`
(`on_get_info`) and `src/cryptonote_protocol/cryptonote_protocol_handler.inl`.

# Changelog

## 0.3.0-alpha1 — native receiver (unreleased)

- Load the native receiver extension to verify incoming classic and CARROT payments. The kit contains the matching adapter-core, native library sources and license notices.
- Keep beta 3.1 (`d80596ad`) as the default CARROT receiver. Select the typed revision (`b3b634b9`) explicitly for its private HF18 test chain.
- Verify and aggregate all qualifying outputs with exact atomic amounts. Persist block hash checkpoints to detect reorganizations and support rollback in the adapter.
- Reject mismatched wallet keys, unsupported network or address types, and out-of-range subaddress indices before issuing an invoice address. Previously a misconfigured checkout could display a different address or reuse one across orders.
- Add opt-in two-of-three fallback for confirmed Watch invoices when one node cannot connect. A responding node with conflicting or invalid evidence holds settlement. Existing invoices keep unanimity.
- Report missing receiver dependencies before scanning or settling an order.

## [0.2.0] - 2026-11-21

- Require complete block and transaction evidence from all configured nodes before advancing scan state.
- Handle authenticated nodes and bound transport response sizes; reject incomplete or inconsistent evidence.
- Document node availability and scan-state requirements. Every configured node must answer; remove or repair unavailable nodes before expecting settlement.
- Reject noncanonical Base58 blocks and keep scalar reduction independent of ambient BCMath scale, using the corrected MoneroPHP codecs.

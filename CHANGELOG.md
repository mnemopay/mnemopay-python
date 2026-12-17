# Changelog

## 1.3.3 - Python 3.10+

Changed:
- Minimum Python is now 3.10 (`requires-python = ">=3.10"`). Python 3.9 reached end of life in October 2025 and is no longer tested in CI. No code changes.

## 1.3.2 - package metadata

Changed:
- PyPI summary, keywords and project URLs now describe what the package is: governance and audit for AI agents (policy engine, risk taxonomy, action ledger, cross-runtime verifiable audit chain) with governed memory and payment rails. The old "Memory + Wallet" summary predated the governance modules. No code changes.

## 1.3.1 - Lightning rail verifies TLS (security)

Security:
- `LightningRail` no longer uses `ssl._create_unverified_context()`. LND REST calls now verify the server certificate (and hostname) by default, so a network-path attacker can no longer read the admin macaroon or tamper with invoices.

Added:
- `LightningRail(..., tls_cert_path=...)`: path to LND's `tls.cert`; trusted as the only CA (hostname still checked).
- `LightningRail(..., tls_fingerprint=...)`: pin the server certificate by SHA-256 (hex, `AA:BB:..` or `sha256:` forms accepted). Checked right after the handshake, before the macaroon header is sent.
- A `UserWarning` when the LND URL is plain `http://`.

Breaking (intentional): LND nodes with a self-signed certificate that previously worked because verification was off now fail with `Request failed: ... CERTIFICATE_VERIFY_FAILED` until `tls_cert_path` or `tls_fingerprint` is configured. There is deliberately no "skip verification" switch.

## 1.3.0 - audit-chain cross-runtime parity

Fixed:
- `canonicalize()` now serializes strings and numbers exactly like JavaScript's `JSON.stringify`. Before, bundles containing non-ASCII text, control characters, or exponent-form floats (for example `1e21`, `1.5e-7`) were hashed differently from the TypeScript SDK and failed its `verifyBundle()` with `root_mismatch`. Verified in both directions against `@mnemopay/sdk` 1.15.0.
- README quickstart no longer calls `settle()` immediately, which always raised during the 30-minute hold.
- Package now ships `py.typed` (it already declared `Typing :: Typed`).

Changed:
- README compatibility table now states precisely which governance pieces Python has.

Note: events serialized with `null` for unset `parent_id`/`signature` still differ from the TS form, which omits absent fields. `AuditChain.roll_and_export()` omits them correctly.

## 1.2.2 - 2026-06-29 - README metadata sync

Changed:
- README compatibility table and test-count metadata now match the published Python 1.2.x package and current TypeScript SDK.

## 1.2.1 - 2026-06-29 - Settlement hold parity

Fixes Python payment lifecycle parity with the TypeScript SDK.

Fixed:
- `MnemoPay.settle()` now enforces the 30-minute escrow settlement hold instead of allowing immediate capture.
- `CommerceEngine.confirm_delivery()` now settles escrow before marking an order delivered, and leaves the order purchased if the hold has not expired so callers can retry.
- README and package docstring examples now call out the escrow hold window.

Tested:
- 456/456 tests passing.

## 1.2.0 — 2026-06-03 — Reputation renaming + Governance layer

This release implements feature parity with the TypeScript SDK's governance and scoring systems.

Added:
- Core module `mnemopay.agent_reputation_scoring` defining `AgentReputationScoring` and primary types `AgentReputationTransaction`, `AgentReputationInput`, `AgentReputationComponent`, `AgentReputationResult`, and `AgentReputationConfig`.
- Sub-package `mnemopay.governance` porting the policy engine, risk classification taxonomy, in-memory/file-backed JSONL `AuditChain` (with JCS canonicalization and tree-Merkle root calculation), and the typed `ActionLedger` trace engine.
- Complete test suites for the reputation renaming and the new governance primitives.

Changed:
- Legacy modules `mnemopay.fico` and `mnemopay.agent_credit_score` (and classes `AgentFICO`, `AgentCreditScore`) are deprecated and subclass `AgentReputationScoring`, raising deprecation warnings to assist in smooth codebase migration.
- Version bumped to `1.2.0`.

## 1.1.1 — 2026-05-30 — Docs + metadata sync

No code changes — documentation and packaging metadata catch up to the 1.1.0 rail work and the current TypeScript SDK state.

Changed:
- `README.md` Features + Modules + compatibility table now reflect the four shipped rails (`MockRail`, `StripeRail`, `PaystackRail`, `LightningRail`) instead of the stale "v1.0.0b4 / not yet" claims. Test count corrected to 435.
- Compatibility table version headers updated to TypeScript v1.12.0 / Python v1.1.1. The TypeScript SDK's governance surface now includes the risk taxonomy, typed action ledger, and governed-skills runner (still **not yet** ported to Python — tracked for a future minor).
- `__init__.py` rails comment de-stale-d (dropped the "v1.0.0b4 — parity with TS v1.6.x" note).

Governance parity (charter / FiscalGate / Article 12 / risk / action ledger / skills) remains a Python gap; open an issue if you need a specific primitive ported.

## 1.1.0 — 2026-05-22 — Paystack + Lightning rails (TypeScript parity)

Adds full Paystack and Lightning Network payment rails to the Python SDK, achieving 100% interface parity with the TypeScript `@mnemopay/sdk` rails surface. Same `PaymentRail` Protocol, same `PaymentRailResult` dataclass, same `HoldOptions`, same capture / release / reverse / settle semantics. Pick your language, pick your rail, ship.

Added:
- `mnemopay.rails.paystack.PaystackRail` — Naira-native escrow holds, bank transfers (`initiate_transfer`), recipient resolution, timing-safe HMAC webhook verification (`hmac.compare_digest`), dynamic minor-unit currency conversion. Inherited dataclasses resolved to avoid default-field placement exceptions.
- `mnemopay.rails.lightning.LightningRail` — LND REST integration with multi-tenant hold-invoice escrows, capture with URL-safe base64 normalization, SSRF mitigations (filters hexadecimal, octal, loopback, private ranges).
- `[paystack]` and `[lightning]` optional dependency groups in `pyproject.toml`.

Tested:
- 435/435 tests passing on `pytest tests/` (was 422/422 pre-rails).
- New `tests/test_rails.py` covers webhook signature roundtrip + tamper detection, capture race protection (threading.Lock), idempotency-key forwarding, SSRF rejection.

Migration: zero-break — additive only. Existing `MockRail` and `StripeRail` users unaffected.

## 1.0.1 — 2026-05-16 — Trademark scrub: FICO → Agent Credit Score

Removes "Agent FICO" branding from the canonical Python surface to remove any implied association with Fair Isaac Corporation. FICO is a registered trademark of Fair Isaac Corporation; this SDK is not affiliated with or endorsed by them. The 300–850 range, five-component methodology, weights, and tier thresholds are unchanged.

Added (new public surface):
- `mnemopay.agent_credit_score` module — canonical import path.
- `mnemopay.AgentCreditScore` class — canonical class name. Subclasses `AgentFICO` so the implementation and output are identical; exists to provide the canonical class name (instantiation does not emit a deprecation warning, unlike the parent).
- Canonical type aliases on the top-level `mnemopay` package: `AgentCreditScoreConfig`, `AgentCreditScoreInput`, `AgentCreditScoreTransaction`, `AgentCreditScoreResult`, `AgentCreditScoreComponent`, `AgentCreditRating`. Each is an alias of the underlying `FICO*` dataclass / enum so `isinstance` checks across both names work.

Deprecated (kept; removal v2.0.0):
- `mnemopay.fico` module — still imports cleanly.
- `mnemopay.AgentFICO` class — instantiation now emits a one-process `DeprecationWarning` (silent by default under CPython; visible under `-W default`, pytest, and most logging setups).
- `FICOConfig`, `FICOInput`, `FICOTransaction`, `FICOResult`, `FICOComponent`, `FICORating` type names — still exported.

Other changes:
- `pyproject.toml` keyword `fico` → `agent-credit-score`.
- `README.md` — updated module table; added a short "Trademark notice" section.
- `mnemopay/fico.py` docstring rewritten with deprecation + trademark notice.
- `__version__` bumped to `1.0.1` (was stale at `1.0.0b4` in `__init__.py` while `pyproject.toml` already said `1.0.0`).

Migration:
- Replace `from mnemopay import AgentFICO` with `from mnemopay import AgentCreditScore`.
- Replace `from mnemopay.fico import AgentFICO` with `from mnemopay.agent_credit_score import AgentCreditScore`.
- Replace `FICOConfig` / `FICOInput` / `FICOResult` etc. with their `AgentCreditScore*` aliases. No behavior change.
- The `NOTICE` file already documented this rename ahead of code; the code now matches.

Tests: 422/422 pass. The one `DeprecationWarning` you'll see during `pytest` is the legacy-name warning firing once in `tests/test_fico.py` — expected and confirms the warning path works.

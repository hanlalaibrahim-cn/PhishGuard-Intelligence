# PhishGuard Intelligence v1.5.0

## Summary

v1.5.0 adds a cross-platform standalone CLI and operational investigation workflows while preserving the existing FastAPI dashboard and detection engines.

## Added

- Hierarchical `phishguard` CLI with URL analyze/batch and email analyze/batch commands.
- Email input from `.eml`/text files or standard input, with optional JSON/HTML reports.
- Attachment metadata inspection, SHA-256, basic magic-byte identification, active-extension checks and ZIP metadata inspection without extraction.
- Optional local ClamAV and YARA scanning adapters with explicit `not_scanned` and `inconclusive` outcomes.
- CAPE v2 REST API adapter for explicit file submission, task status and JSON report retrieval.
- Local SQLite SOC cases with URL, email and attachment evidence.
- HMAC-SHA256 signed trusted mail-gateway evidence import, gateway allowlisting and Message-ID binding.
- CLI documentation and regression tests.

## Safety controls

- URL and email links are not fetched.
- Attachments are not executed or extracted.
- Sandbox upload requires `--confirm-upload`, an explicitly configured CAPE endpoint and an operator-managed isolated CAPE environment.
- Remote CAPE endpoints must use HTTPS; redirects are not followed; task IDs are numeric-only.
- Gateway evidence requires an allowlisted gateway ID, HMAC signature verification and matching Message-ID.
- Antivirus absence or scanner errors never produce a clean verdict.

## Deferred

QR/OCR, Microsoft 365/Google Workspace tenant integrations and a trained unknown-threat anomaly model are not included in v1.5.0.

## Validation

The release is tested with the repository's full automated suite. External ClamAV, YARA, CAPE and mail-gateway systems require separate operator installation and integration testing; their availability is not implied by the Python test suite.

Final archive validation: 62 automated tests pass after extraction into a clean directory; the packaged CLI reports version 1.5.0 and exposes the expected command groups. The wheel build includes the dashboard static assets. External AV, CAPE and mail-gateway services were not available in the build environment and were not represented as end-to-end tested.

# MCF Review — PhishGuard v1.5 CLI

## Scope decision

Approved scope: cross-platform CLI; URL and email analysis; attachment inspection and optional AV/YARA scanning; CAPE API adapter; trusted signed mail-gateway verdict import; local SOC case management; preserve web dashboard/API.

Deferred: QR/OCR, Microsoft 365/Google Workspace tenant integration and trained unknown-threat anomaly model.

## Review findings and decisions

1. The v1.4 CLI was a single URL command. v1.5 introduces grouped commands and reuses existing URL/email engines.
2. Attachment handling is non-executing and does not extract archives. Antivirus scanners are optional external dependencies; absence is `not_scanned`, not `clean`.
3. CAPE is an external isolated service. The CLI adapter requires explicit upload confirmation, HTTPS for remote endpoints, bounded file size, bounded response size, numeric task IDs and no redirects. The Python project does not install or harden CAPE, hypervisors, guest VMs or network containment.
4. Email Authentication-Results headers remain untrusted. Trusted gateway evidence is accepted only through a signed JSON contract with HMAC-SHA256, configured gateway allowlisting and Message-ID matching. A real receiving-gateway connector remains a deployment integration task.
5. SQLite case storage is local by default. Production deployments must define access, encryption, retention, backup and evidence-chain-of-custody policies.
6. CLI and web application use shared existing analysis functions; no duplicate URL/email detection implementation was introduced.

## Acceptance criteria

- CLI help and grouped commands work without starting FastAPI.
- URL and email analysis commands call existing engine functions.
- Attachment inspection records hashes and metadata without executing or extracting content.
- Missing antivirus engines never report a clean verdict.
- CAPE upload requires explicit confirmation and a configured service.
- Gateway evidence fails closed without trusted gateway allowlisting, HMAC verification and Message-ID match.
- Cases persist locally and preserve structured evidence records.
- Full existing and v1.5 regression suite passes.

## Verification boundary

Automated tests validate local logic and mocked/configuration boundaries. They do not certify malware detection efficacy, CAPE isolation, ClamAV signature currency, YARA rule quality, or the authenticity of a production mail-gateway integration.

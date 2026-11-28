# PhishGuard Intelligence v1.4.0

## Email security review workspace

- Added a dedicated Email Review workspace to the charcoal/black dashboard.
- Accepts pasted raw email/body content and local `.eml` files.
- Added sender identity analysis: From, Reply-To, Return-Path and brand display-name/domain consistency.
- Added SPF/DKIM/DMARC header-claim parsing with explicit untrusted status for pasted headers.
- Added Received-hop metadata and IP extraction.
- Extracts up to 100 unique HTTP(S) links and analyses each with the existing URL engines without opening them.
- Added OAuth/OIDC authorization URL inspection: client ID presence, scopes, high-impact scope markers and independent redirect URI analysis.
- Added attachment filename, MIME type, size, extension, double-extension and SHA-256 metadata checks. Attachments are never executed or extracted.
- Added explainable social-engineering cues for urgency, credential, payment, secrecy and OAuth/device-code lures.
- Added transparent cross-layer anomaly correlation. This is not a trained zero-day model.
- Added optional DNS/TLS/RDAP enrichment for sender and embedded link domains; disabled by default and uses existing public-address validation.
- Added JSON investigation export and regression tests.

## Safety and limitations

- Email links are never fetched or opened.
- Email attachments are never executed, opened, unpacked or detonated.
- Authentication headers from pasted messages are claims, not trusted verification.
- OAuth URLs and requested scopes are risk indicators; identity-provider tenant logs and app registrations remain authoritative.
- Grammar is not treated as a deterministic phishing classifier.
- A low risk score does not prove safety.

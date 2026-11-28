# Email Security Review — v1.4.0

PhishGuard adds offline email triage through `POST /api/analyze/email` with JSON `{ "raw_email": "...", "enrich": false }`.

## Input

- Paste complete RFC 5322/MIME message source or body-only text.
- Load a local `.eml` file in the browser; the browser reads it and sends its text to the local API.
- Maximum input size: 2 MB.

## Analysis layers

1. Sender identity: From, Reply-To, Return-Path and display-name/domain inconsistencies.
2. Authentication: SPF, DKIM and DMARC claims from Authentication-Results/Received-SPF headers.
3. Header forensics: Received hop count, extracted IPs and Message-ID presence.
4. Embedded URL intelligence: up to 100 unique HTTP(S) URLs passed to the existing passive URL analysis engine.
5. OAuth/OIDC review: authorization-style URLs, client_id presence, redirect_uri, scope and selected high-privilege scope markers.
6. Attachment metadata: filename, content type, size, extension risk and SHA-256 hash.
7. Social engineering: urgency, credential, payment, secrecy and generic-greeting cues.
8. Unknown-threat anomaly: explainable correlation across independent categories.

## Safety boundaries

- No email link is opened or fetched.
- DNS/TLS/RDAP enrichment is disabled by default. If enabled, sender and embedded link domains use the existing public-address validation before destination TLS connections.
- Attachments are not executed, opened, unpacked or detonated.
- SPF/DKIM/DMARC results copied into a message are untrusted claims. A pasted email cannot establish that the receiving gateway inserted them.
- OAuth URLs do not establish whether an app is malicious. Validate publisher, client ID, tenant, redirect URI, scopes, consent grants and audit logs in the identity provider.
- Grammar and social-engineering language indicators are heuristics, not proof.
- The anomaly engine is cross-layer rule correlation, not a trained zero-day detector.

## API example

```json
{
  "raw_email": "From: Security <notice@example.test>\\nSubject: Verify account\\n\\nPlease sign in immediately.",
  "enrich": false
}
```

## Operational recommendation

For SOC deployment, place PhishGuard behind an authenticated internal service, apply upload and request limits, retain original message hashes for chain-of-custody, and use trusted mail-gateway authentication verdicts rather than relying on user-pasted headers. Add a sandbox/AV integration only as a separate, isolated service with explicit authorization.

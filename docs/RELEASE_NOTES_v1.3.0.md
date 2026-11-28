# PhishGuard Intelligence v1.3.0

## Detection improvements
- Added Unicode/IDN hostname inspection: Punycode decoding, mixed-script detection, a curated confusable skeleton, and brand-confusable correlation.
- Added passive infrastructure signals for localhost, loopback/private/non-global IP targets, and known dual-use tunnel providers including Cloudflare Tunnel, ngrok, LocalTunnel and others.
- Added low-confidence URL campaign tracking markers and offline HTML checks for common phishing-simulation template placeholders and GoPhish string references.
- Increased the minimum risk floor for strong brand-spoof evidence and credential paths on local/private targets. Risk remains a triage score, not a calibrated probability.
- Dashboard now exposes Unicode and infrastructure intelligence layers and identifies seven analysis layers.

## Safety and limitations
- No URL is fetched or opened by these new checks.
- Tunnel providers are dual-use. A tunnel hostname alone is not a phishing verdict.
- GoPhish, Zphisher and similar tools cannot be reliably identified from a URL alone. Their use is inferred only from weak artifacts when present in caller-supplied HTML or URL structure; these signals require corroboration.
- Unicode logic is a curated UTS #39-inspired subset, not a complete implementation of Unicode confusables data. Legitimate multilingual domains may need review.
- Localhost/private-address findings identify a target class, not maliciousness; local development environments can be legitimate.

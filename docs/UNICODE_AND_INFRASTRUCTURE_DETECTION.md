# Unicode and infrastructure detection

PhishGuard v1.3 adds passive inspection for mixed-script hostnames, common Unicode confusables, Punycode/IDN labels, local/private targets, dual-use tunnelling providers, and weak phishing-campaign URL/HTML artifacts.

## Interpretation
- A Unicode confusable that resembles a configured brand is a high-impact spoofing signal.
- Mixed scripts and Punycode are review signals; neither is inherently malicious.
- `localhost`, loopback and RFC1918/private addresses can be legitimate in a lab. They become more suspicious when paired with login/credential paths.
- Cloudflare Tunnel, ngrok, LocalTunnel and similar services are legitimate dual-use infrastructure. A tunnel alone must not be classified as phishing.
- GoPhish/Zphisher are not reliably fingerprintable from a URL alone. Confirm with authorized HTML/header evidence and threat intelligence. PhishGuard does not generate campaigns or phishing links.

## Unicode standard alignment
The approach is inspired by Unicode Technical Standard #39 (UTS #39), especially mixed-script and confusable detection. The implementation uses a curated mapping and Unicode character-name heuristics; it is not a complete normative UTS #39 implementation. See https://unicode.org/reports/tr39/.

## Operational safety
All new checks are offline and do not perform DNS resolution, HTTP requests, browser navigation or tunnel access. Existing opt-in enrichment remains separately controlled.

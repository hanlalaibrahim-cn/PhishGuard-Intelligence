# Security Policy

## Reporting a vulnerability

Please do not publish exploit details for an unpatched vulnerability. Open a private security advisory in the GitHub repository when enabled, or contact the repository maintainer through a verified security contact.

## Safe operation

- Submitted URLs are not fetched by the scanner.
- DNS/TLS/RDAP enrichment is explicitly opt-in. All destination DNS answers are checked for global routability before TLS connections; TLS connects to the validated IP rather than resolving the hostname a second time.
- RDAP requests go to a fixed service endpoint and redirects are disabled.
- HTML analysis only parses caller-provided source, enforces a 1 MB limit and never executes scripts.
- Threat-feed analysis reads a local file only. Do not configure arbitrary feed URLs in the scan path.
- Do not add active website fetching to the API process. Any future browser/page retrieval must run in a dedicated disposable sandbox with egress controls, DNS/IP revalidation on every redirect, strict timeouts, response-size limits, content-type restrictions and audit logs.
- Never load untrusted pickle files. The inherited model pickle is preserved for research provenance and is not automatically loaded by PhishGuard.
- Keep API keys and credentials out of source control.

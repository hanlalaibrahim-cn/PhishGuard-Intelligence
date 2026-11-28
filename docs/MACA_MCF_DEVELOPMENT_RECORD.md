> **Release note:** This is a historical development record. The earlier decision to retain the original research archive under `legacy/` was superseded for the GitHub-ready v1.5.1 source release. Materials with unverified redistribution rights are excluded; see [RESEARCH_PROVENANCE.md](RESEARCH_PROVENANCE.md).

# MACA + MCF Development Record — PhishGuard Intelligence v1.3.0

## Invocation and execution model

This work uses the user's MACA + MCF operating design as a structured role-based engineering process. The roles below were applied as review perspectives by the coordinating implementation process; this record does not claim that separate autonomous agents or an external jury executed independently.

## MACA — execution organization

- **Captain / coordinator:** owns scope, integration order, release criteria and conflict resolution.
- **Manager:** decomposes work into five engine workstreams and UI/UX, tests, documentation and packaging.
- **Resource allocator:** prioritizes correctness and safe defaults; keeps active network access opt-in.
- **Brand Intelligence lead:** official-domain recognition, brand-token impersonation and IDN/homoglyph review.
- **Domain Intelligence lead:** passive domain parsing plus opt-in DNS, TLS and RDAP enrichment.
- **Web Content lead:** offline HTML parser for credential inputs, form destinations, iframes and external scripts.
- **Threat Intelligence lead:** local indicator feed correlation and feed provenance.
- **ML Intelligence lead:** optional local model inference and calibrated training pipeline.
- **Product/UI lead:** matte charcoal interface, accessible contrast, restrained motion and responsive layouts.
- **QA/security lead:** regression tests, API tests, input limits, network safety review and documentation.

## MCF — courtroom review

### Tier 3 offense

- Flagged any design that fetches a submitted URL by default as unsafe.
- Flagged unbounded HTML parsing, arbitrary remote feed URLs, and private/reserved IP connections as SSRF or resource-exhaustion risks.
- Flagged brand allowlists as incomplete and false-positive-prone.
- Flagged model confidence as untrustworthy unless calibration and data-split limitations are documented.

### Tier 3 defense

- Defended a modular five-engine design with explicit evidence provenance.
- Defended offline HTML inspection as a useful initial content-analysis capability without executing page scripts.
- Defended local threat feeds as reproducible and usable offline.
- Defended retaining the original project under `legacy/` as research provenance.

### Tier 2 technical reviewers

- **Detection reviewer:** require brand lookalike checks, credential-path indicators, URL structure signals and evidence codes.
- **Safety reviewer:** require passive-by-default operation, bounded HTML input and public-address validation for opt-in enrichment.
- **ML reviewer:** require optional model loading, schema alignment and calibrated training rather than fabricated model results.
- **UX reviewer:** reject blue gradients and generic neon styling; require neutral surfaces, restrained status colors and functional motion.

### Tier 1 judge — decisions

1. Adopt five separately reported intelligence layers.
2. Keep URL fetching disabled; accept caller-supplied HTML for offline parsing.
3. Make DNS/TLS/RDAP enrichment explicit opt-in. Resolve and validate all destination addresses as public, then connect to validated IPs for TLS.
4. Restrict RDAP requests to the fixed RDAP service endpoint; do not redirect to arbitrary hosts.
5. Use a local threat-feed file; no arbitrary feed URL ingestion during scans.
6. Treat brand matches as signals, not definitive proof. Starter brand list is explicitly non-exhaustive.
7. Treat ML as optional; never claim a model is installed when no artifact exists.
8. Replace gradient UI with charcoal/black surfaces, neutral typography and subtle transitions.

## OVERSEER — append-only activity record

- Inspected the v1.1.0 source tree, existing API, scoring/features, UI assets, model trainer, report exporter and tests.
- Replaced single-layer heuristic scoring with multi-engine result composition.
- Added brand/domain/content/threat/ML intelligence modules.
- Added offline HTML inspection endpoint.
- Added optional domain enrichment and local threat-feed correlation.
- Rebuilt the dashboard in a restrained charcoal visual system with responsive layout and micro-animations.
- Updated calibrated model training and report export compatibility.
- Added regression coverage for brand impersonation, official Booking.com recognition, subdomain deception, Punycode lookalikes, offline HTML analysis, private-IP enrichment blocking and passive defaults.
- Executed final test suite: 26 passed. Python compilation succeeded. A training smoke test successfully trained and wrote a calibrated model artifact using a transformed sample of the legacy labelled data.

## Known limitations / release gates

- Brand registry is a curated starter list, not an exhaustive commercial brand dataset.
- Public-suffix extraction uses a small built-in suffix set; production deployment should adopt a maintained Public Suffix List package.
- Domain enrichment requires outbound DNS/TLS/RDAP access and may be blocked or incomplete.
- HTML inspection only analyzes caller-provided source; it does not browse or execute remote pages.
- Threat-feed directory is intentionally empty by default; operators must review the allowlisted feed updater output, terms, provenance and freshness before relying on it.
- No ML artifact is shipped as a verified calibrated model. Train using a cleaned, domain-grouped and time-aware dataset before relying on model scores.
- Risk score is a triage score, not a calibrated probability.


## v1.3 MACA/MCF follow-up
- Detection workstream: Unicode confusables, IDN decoding, mixed-script and character-swap checks.
- Infrastructure workstream: local/private targets, Cloudflare Tunnel and other dual-use tunnel-provider signals, plus weak campaign markers.
- QA workstream: regression tests for official domains, mixed-script spoofing, ASCII substitutions, localhost targets and tunnel false-positive boundaries.
- MCF decision: tunnel/tool markers alone must not produce a phishing verdict; require corroborating brand, content, campaign or threat-feed evidence.
- Safety decision: no active URL fetching or phishing-link generation was introduced.


## v1.4 MACA/MCF email-security expansion

### MACA workstreams
- Email forensics: parse RFC 5322/MIME headers and bodies, sender identity, Received hops, and attachment metadata.
- URL and identity intelligence: inspect embedded links using the existing URL engines; identify OAuth/OIDC authorization-style URLs, requested scopes and redirect URI values for analyst review.
- Social-engineering analysis: surface urgency, credential, payment, secrecy and generic-greeting cues without claiming automated grammar certainty.
- Safety engineering: do not fetch links or execute attachments; optional DNS/TLS/RDAP enrichment is operator-controlled and inherits public-address validation.
- UX/API: add an Email Review workspace, paste-source input, local `.eml` file reading and JSON export.

### MCF decisions
1. Treat Authentication-Results and Received headers from pasted email as attacker-controlled until validated against the trusted receiving gateway.
2. SPF/DKIM/DMARC absence is `unknown`, not `fail`; header claims are never marked trusted by this offline parser.
3. OAuth/OIDC links are review indicators, not proof of malicious consent. Analysts must validate app publisher, client ID, tenant, redirect URI, requested scopes, consent grants and identity-provider audit logs.
4. Attachments are metadata-inspected and SHA-256 hashed only; no execution, archive extraction or detonation occurs.
5. The unknown-threat layer is transparent cross-layer anomaly correlation, not a trained zero-day classifier.
6. Grammar is not assigned a deterministic malicious score; only explainable social-engineering language cues are surfaced.

### OVERSEER activity
- Added `phishguard/intelligence/email_analysis.py` and `/api/analyze/email`.
- Added paste-email and local `.eml` review UI, sender/domain enrichment opt-in, link analysis, OAuth triage, attachment hashing and evidence export.
- Added regression tests for body-only input, sender mismatch, OAuth scopes, authentication-header trust boundaries and attachment metadata.

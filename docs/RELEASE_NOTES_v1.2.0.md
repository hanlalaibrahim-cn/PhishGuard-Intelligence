# PhishGuard Intelligence v1.2.0

## Delivered

- Five-engine assessment composition: brand, domain, offline HTML content, local threat intelligence and optional ML.
- Brand detection for a curated set of 14 brand families, official-domain recognition, suspicious brand tokens, basic edit-distance lookalikes and common Unicode confusable/Punycode checks.
- Opt-in DNS A/AAAA/MX/NS/TXT, TLS certificate and RDAP lookups. Destination IPs are validated as globally routable before TLS connects to a pinned resolved IP.
- RDAP registration/expiration event extraction where available.
- Offline HTML parser for password inputs, cross-host form actions, iframes and external scripts; 1 MB input cap; no script execution or URL fetching.
- Local threat-domain feed correlation and a manual allowlisted OpenPhish community feed updater.
- Optional local ML artifact inference and sigmoid-calibrated training, with PR-AUC and Brier score reporting.
- Rebuilt responsive charcoal/black UI with neutral typography, subtle transitions, accessible risk colors, and no blue/gradient visual treatment.
- API endpoints for URL analysis, batch analysis and caller-supplied HTML inspection.

## Validation

- Automated tests: 26 passed.
- Python bytecode compilation: passed.
- JavaScript syntax check with Node.js: passed where Node.js was available in the build environment.
- Model training smoke test: passed on a transformed 300-row sample of the inherited labelled dataset; three calibrated model candidates trained and a model artifact was written to a temporary directory.
- Feed updater CLI help: passed.
- API TestClient smoke tests: passed.

## Not claimed

- No live OpenPhish feed download was performed during this build.
- No live DNS/TLS/RDAP lookup was used as a release test; network access varies by environment.
- No external target website was fetched or executed.
- No production phishing-detection accuracy is claimed.
- The model smoke test is not a real-world benchmark; domain/time-disjoint validation remains required.
- Brand coverage and public-suffix parsing are incomplete.
- A full browser sandbox for active page retrieval, production authentication, persistent case management and STIX export are not included in this release.

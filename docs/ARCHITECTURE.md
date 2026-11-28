# Architecture — v1.5.1

PhishGuard is a modular monolith with five independent intelligence layers and a local-first dashboard.

- `core/features.py`: deterministic URL normalization and structural feature extraction.
- `core/scoring.py`: evidence aggregation across URL heuristics, brand, domain, threat and optional ML signals.
- `intelligence/brands.py`: curated official-domain matching, brand token detection, typo and Punycode/confusable heuristics.
- `intelligence/domain.py`: passive registrable-domain analysis and explicit opt-in DNS/TLS/RDAP enrichment.
- `intelligence/content.py`: bounded offline HTML parsing of caller-provided source; no scripts execute and no page is fetched.
- `intelligence/threat.py`: exact/subdomain correlation against a local operator-managed domain list.
- `intelligence/ml.py`: optional model artifact loading with feature-schema alignment.
- `dataset/pipeline.py`: local CSV ingestion, source-declared labels, normalization, deduplication and metadata.
- `models/train.py`: calibrated baseline model comparison and joblib artifact generation.
- `api/main.py`: FastAPI REST API and static dashboard.
- `static/`: responsive charcoal UI, neutral surfaces and restrained transitions.
- `reports/export.py`: JSON, CSV and HTML report exporters.
- `cli.py`: hierarchical cross-platform CLI; reuses shared URL/email analysis services.
- `operations/attachments.py`: bounded non-executing file inspection, SHA-256, archive metadata and optional ClamAV/YARA adapters.
- `operations/email_files.py`: explicit bounded email attachment extraction; no execution.
- `operations/sandbox.py`: explicit CAPE v2 API adapter; samples are uploaded only with confirmation.
- `operations/gateway.py`: HMAC-signed, allowlisted mail-gateway verdict import bound to Message-ID.
- `operations/cases.py`: local SQLite SOC cases and structured evidence records.

## Trust boundaries

- URL analysis is passive by default and never fetches the submitted URL.
- DNS/TLS/RDAP enrichment is opt-in. DNS answers are checked for global routability; TLS connects to an already-validated IP with the hostname used for SNI/certificate validation. Private, loopback, link-local and reserved destinations are blocked.
- RDAP queries go to the fixed `rdap.org` endpoint. Redirects are not followed.
- HTML inspection accepts caller-provided text, limits it to 1 MB, parses it without script execution and does not fetch remote resources.
- Threat-feed correlation reads a local file; feed updates are an operator action.

## Model caveats

The trainer uses a stratified random split and sigmoid calibration within training folds. It does not guarantee domain-disjoint or time-disjoint evaluation. Use grouped/time-based holdouts, investigate duplicate feature vectors and report class-specific metrics before claiming generalization. No model artifact is assumed to exist; inference clearly reports when it is unavailable.

## Scoring caveat

The risk score is a triage score, not a calibrated probability. `low` must not be interpreted as safe or legitimate. Brand data is a curated starter registry and registrable-domain parsing uses a small built-in suffix set.


## v1.3 analysis layers
The API exposes Unicode security and infrastructure intelligence as additional evidence layers. Both are passive: they do not perform DNS or HTTP requests. See `UNICODE_AND_INFRASTRUCTURE_DETECTION.md`.

## v1.5 operational boundaries

The CLI is independently runnable without FastAPI. ClamAV and YARA are optional local scanners; absent engines produce `not_scanned`, not a clean result. CAPE must be separately deployed and hardened on an isolated analysis host. The gateway adapter accepts only operator-signed verdict records and does not directly connect to Exchange or Google. QR/OCR, cloud tenant integrations and trained anomaly detection are deferred.

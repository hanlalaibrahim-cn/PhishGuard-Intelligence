> **Release note:** This is a historical review record. Its recommendation to retain all original research assets under `legacy/` was superseded for the GitHub-ready v1.5.1 source release because redistribution rights were not established. See [RESEARCH_PROVENANCE.md](RESEARCH_PROVENANCE.md).

# MCF Review Record – PhishGuard Intelligence

This is a documented engineering review rubric, not evidence that independent autonomous agents executed the repository.

## Offense findings from the source baseline

- `havingIP()` passed the entire URL to `ipaddress.ip_address()` rather than the parsed hostname.
- The legacy extractor referenced WHOIS functionality with a commented/missing import in the supplied script.
- Domain extraction was commented out while related feature/schema assumptions remained.
- The legacy implementation used obsolete Alexa traffic ranking and synchronous live requests without robust safety controls.
- WHOIS age logic used absolute date differences, masking temporal direction and expiry semantics.
- HTML checks relied on fragile regular expressions and had incorrect iframe matching semantics.
- The legacy feature function's label/schema contract was inconsistent with the project script.
- The supplied README describes 17 features, while the notebook's extraction function constructs a Domain field plus 17 indicators and a label; this needs explicit reconciliation.

## Defense findings

- Original research, notebooks, feature descriptions, CSV datasets and saved model provide a useful provenance baseline.
- The original project has an understandable supervised-learning objective and compares multiple model families.

## Judge decisions implemented

1. Preserve the original research under `legacy/` without importing it into runtime code.
2. Rebuild a modular, testable implementation.
3. Default to passive URL-only analysis; never contact submitted destinations.
4. Normalize and validate URLs before extracting features.
5. Explain every weighted heuristic indicator and state limitations.
6. Provide local CSV dataset generation with source-declared labels, deduplication and metadata.
7. Provide reproducible baseline training and metric exports, while documenting split limitations.
8. Add API, dashboard, CLI, report exporters, tests and container packaging.

## Not yet claimed as complete

- DNS/RDAP/TLS/HTML live enrichment, production threat-feed integrations, SHAP, calibrated ensembles, STIX export, authentication, persistent investigation history, browser extension and production-grade deployment hardening.
- No real-world accuracy claim is made for the new heuristic engine.

## Dataset verification

The supplied `5.urldata.csv` was inspected directly: 10,000 rows, 18 columns, 5,000 records for each label, 5,626 duplicate complete rows, and 3,553 distinct values in the `Domain` column. These duplicate complete rows can inflate random-split evaluation if identical records cross the split boundary. A domain-grouped and time-aware holdout should be run before publishing performance claims. The legacy notebook's training/evaluation cells and the README's stated XGBoost result should be reconciled and reproduced before citing the reported score.

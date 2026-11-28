# Research provenance and excluded legacy materials

PhishGuard Intelligence evolved from an earlier phishing-URL machine-learning research project.

The original archive included research notebooks, a presentation, a serialized model, and multiple third-party datasets. Their redistribution rights and licensing terms were not sufficiently established in the supplied source materials. Those files are intentionally **not included** in this GitHub-ready source release.

The current application does not import or execute the old notebooks or scripts and does not load the inherited serialized model. The current runtime uses the implementation under `phishguard/` and the operator-managed local threat-feed file under `data/threat_feeds/`.

If the maintainer later wants to restore any legacy research material, first verify the original source, attribution requirements, redistribution permissions, and model/data licensing. Do not assume that a new license applied to this repository automatically covers third-party research data.

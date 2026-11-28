# Build validation — PhishGuard Intelligence v1.5.1

**Validation run:** 28 November 2026  
**Source:** final GitHub-preparation working tree

## Checks completed in this environment

| Check | Result |
|---|---|
| Automated Python tests | **74 passed** |
| Python bytecode compilation (`phishguard`, `scripts`) | Passed |
| CLI module help (`python -m phishguard --help`) | Passed |
| JavaScript syntax (`node --check phishguard/static/app.js`) | Passed |
| Wheel build (`pip wheel --no-deps --no-build-isolation`) | Passed |
| Wheel artifact | `phishguard_intelligence-1.5.1-py3-none-any.whl` |
| Wheel SHA-256 | `1833ad8b95d56224baacb0c275544d63d6bbc0f8ed5a365afb035d053f356d06` |

The wheel was built using the locally available build tools without downloading dependencies. This confirms package metadata and wheel construction in this environment; it does not confirm that all optional integrations are installed or operational.

## Not verified in this environment

- Full browser automation: the browser workflow still requires a manual or CI browser test. The maintainer has separately reported that the GUI email investigation works in their browser.
- External ClamAV, YARA, CAPE, DNS/RDAP/TLS and trusted mail-gateway integrations require separately configured services and were not live-tested.
- Remote GitHub Actions has not been run against the maintainer's repository.
- The test suite does not establish real-world phishing detection accuracy or guarantee safety against every malicious input.
- The provenance comparison is focused, not an exhaustive legal or commercial plagiarism certification.

## Release interpretation

These checks validate the local source package and its build path. They do not constitute a security certification, legal opinion, penetration test or guarantee of detection accuracy.

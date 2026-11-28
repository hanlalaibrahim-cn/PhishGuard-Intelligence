# PhishGuard Intelligence v1.5.1

## Professional CLI reporting

- Added a branded startup banner when `phishguard` is invoked without arguments.
- Updated project branding to identify CyberNomad-HA as maintainer rather than claim sole original authorship.
- Added human-readable terminal reports for URL, email, and attachment investigations.
- Added consistent section headings, spacing, wrapped descriptions, verdict summaries, and evidence presentation.
- Added severity-aware terminal colors when output is interactive; respects the `NO_COLOR` environment variable and disables ANSI colors for redirected output.
- Added concise batch summaries.
- Updated CLI error and interruption messages with PhishGuard branding.
- Preserved existing detection functions and command syntax.
- Preserved JSON and HTML report export options; JSON is no longer the default terminal presentation.

## Scope and limitations

This release changes presentation, not detection logic. A low risk score is not proof of safety. Scanner and sandbox integrations remain dependent on their separately configured external tools and services.


## Maintenance and hardening update

- Retained the existing URL, email, HTML, attachment, case, report and sandbox workflows.
- Improved email body extraction so URL query strings are not treated as ordinary social-engineering language.
- Added Microsoft identity-provider domain coverage for `microsoftonline.com` and `microsoft365.com`.
- Bounded MIME parsing to 256 parts and enforced a 2 MB UTF-8 input limit.
- Improved email GUI file validation, loading feedback, error handling and resilient result rendering.
- Restricted the local API to loopback Host/Origin values, applied security headers to rejected responses, and disabled interactive API docs by default.
- Restricted the Docker Compose published port to loopback.
- Removed internal development-process records from the release archive while retaining research provenance and licence-status documentation.

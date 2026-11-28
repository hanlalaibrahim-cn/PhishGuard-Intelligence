# PhishGuard Intelligence CLI Guide (v1.5.1)

When `phishguard` is run without arguments, the CLI displays the PhishGuard Intelligence welcome banner. Investigation results are displayed as readable terminal reports by default. Use `--json` to save machine-readable JSON and `--html` to save an HTML report where supported.


## Scope

v1.5 adds a standalone cross-platform CLI over the existing URL and email analysis engines, safe attachment inspection, optional local antivirus/YARA execution, an explicitly configured CAPE API adapter, and local SQLite case/evidence tracking.

QR/OCR, Microsoft 365/Google Workspace integrations, and a trained unknown-threat anomaly model are explicitly deferred. The existing web dashboard and API remain available and share the existing analysis services.

## Install

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -e .
```

On Linux/macOS, activate `.venv` with `source .venv/bin/activate` and run the same `python -m pip install -e .` command. If the `phishguard` executable is not on PATH, use `python -m phishguard` or `.venv/Scripts/phishguard.exe` on Windows.

Optional Python YARA support:

```powershell
python -m pip install -e ".[antivirus]"
```

ClamAV must be installed separately and `clamscan` must be available on PATH. The YARA command-line tool can also be used instead of the optional Python package.

## URL investigation

```powershell
phishguard url analyze "https://example.com"
phishguard url analyze "https://example.com" --enrich --json reports/url.json --html reports/url.html
phishguard url batch --input urls.txt --json reports/batch.json --csv reports/batch.csv
```

URL analysis is passive by default. `--enrich` explicitly enables the existing DNS/TLS/RDAP enrichment. Submitted pages are not fetched.

## Email investigation

```powershell
phishguard email analyze --file suspicious.eml --json reports/email.json --html reports/email.html
phishguard email analyze --file suspicious.eml --extract-attachments-to .\extracted --scan-attachments --yara-rules .\rules\phishguard.yar
Get-Content .\email.txt -Raw | phishguard email analyze --stdin
phishguard email batch --input .\mailbox-export\ --json reports/mailbox.json
```

The email parser inspects message headers, body text/HTML, embedded URLs, OAuth authorization URL indicators, attachment metadata and hashes. Attachment extraction is opt-in, bounded and writes only to the selected directory; `--scan-attachments` invokes configured AV/YARA engines on extracted files. It does not execute attachments or open links. Email batch mode currently processes `.eml` files directly inside the supplied directory (not recursively).

## Attachment inspection and scanning

```powershell
phishguard attachment inspect .\attachments\invoice.docm
phishguard attachment scan .\attachments\invoice.docm --yara-rules .\rules\phishguard.yar --json reports/attachment.json
phishguard attachment batch --input .\attachments\ --yara-rules .\rules\phishguard.yar --json reports/attachments.json
```

Inspection is non-executing and does not extract archive contents. It records SHA-256, basic file signatures, extension mismatches, active extensions and ZIP metadata. Scanning invokes locally installed ClamAV and/or YARA when configured. Exit codes: `0` no detection by available scanners, `2` a scanner or rule detected a threat, `3` scanning was unavailable or inconclusive. A clean scanner result is not proof of safety. Encrypted archives, unsupported file types and nested content may require separate tooling.

## CAPE sandbox adapter

The CAPE service must already be installed and isolated on a dedicated analysis host with disposable guest VMs and restricted egress. PhishGuard does not install CAPE or create the VM isolation boundary.

Configure the server root URL and token in the environment (do not put tokens in source control):

```powershell
$env:PHISHGUARD_CAPE_API_URL = "https://cape.internal.example"
$env:PHISHGUARD_CAPE_API_TOKEN = "YOUR_TOKEN"
phishguard sandbox check
phishguard sandbox submit .\sample.bin --confirm-upload
phishguard sandbox status 123
phishguard sandbox report 123 --output reports/cape-123.json
```

The adapter uses the CAPE v2 API routes under `/apiv2/`: `cuckoo/status`, `tasks/create/file`, `tasks/view/{id}/` and `tasks/get/report/{id}/`. CAPE endpoint enablement, authentication, API throttling and guest isolation are operator responsibilities. Submission transfers the sample to the configured CAPE service and therefore requires the explicit `--confirm-upload` flag. The adapter refuses non-HTTPS remote endpoints and does not follow HTTP redirects.

## Trusted mail-gateway authentication evidence

Pasted `Authentication-Results` and `Received-SPF` headers remain untrusted claims. To attach a gateway verdict, an integration on the receiving mail system must export a signed JSON record that binds the gateway ID, message ID and SPF/DKIM/DMARC results. Configure:

```powershell
$env:PHISHGUARD_TRUSTED_GATEWAYS = "exchange-prod-01"
$env:PHISHGUARD_GATEWAY_HMAC_SECRET = "a-long-random-secret-from-your-secret-manager"
phishguard email analyze --file suspicious.eml --gateway-evidence gateway-verdict.json
```

Evidence JSON fields: `gateway_id`, `message_id`, `received_at`, `authentication` (`spf`, `dkim`, `dmarc`) and `signature`. The HMAC-SHA256 signature is calculated over the JSON object excluding `signature`, serialized with sorted keys and compact separators (`json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)`). The gateway ID must be allowlisted and the message ID must match the email. Protect and rotate the shared secret. This is an adapter contract; v1.5 does not directly connect to Exchange Online, Google Workspace or a mail gateway.

## Local SOC cases

```powershell
phishguard case create --title "Suspicious supplier invoice"
phishguard case add PG-XXXXXXXXXX --type email --input .\suspicious.eml
phishguard case add PG-XXXXXXXXXX --type url --input "https://example.test/login"
phishguard case add PG-XXXXXXXXXX --type attachment --input .\invoice.docm
phishguard case view PG-XXXXXXXXXX
phishguard case report PG-XXXXXXXXXX --format html --output reports/case.html
```

The local SQLite database defaults to `~/.phishguard/cases.sqlite3`. Set `PHISHGUARD_CASE_DB` to use a different location. Case data and evidence are local to the analyst workstation unless separately backed up.

## Safety and known boundaries

- No submitted URL is fetched by the URL or email analysis commands.
- Attachment inspection never executes or extracts a sample.
- Antivirus scanning depends on locally installed engines and signatures being current.
- CAPE detonation occurs only after explicit upload to an operator-configured external sandbox service. Do not point this adapter at a public sandbox if samples contain confidential or regulated information.
- CAPE deployment, VM hardening, network containment, snapshot rollback, sample retention and access controls are not delivered by the Python package.
- Gateway verdicts are accepted only with an operator-configured HMAC secret, gateway allowlist and matching Message-ID. A trusted adapter must create the signed record from the receiving gateway's authoritative result.
- This release does not implement QR/OCR, cloud tenant integrations or trained anomaly detection.
- A low-risk result or a no-detection antivirus result does not establish that an email, URL or file is safe.

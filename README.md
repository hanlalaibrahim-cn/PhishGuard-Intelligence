<div align="center">

# 🛡️ PhishGuard Intelligence

### Investigate phishing. Understand the evidence. Make safer decisions.

**A local-first phishing investigation platform with a web dashboard, cross-platform CLI, email analysis, attachment inspection and case management.**

[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/API-FastAPI-009688?logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20Linux%20%7C%20macOS-informational)](#installation)
[![Version](https://img.shields.io/badge/Version-1.5.1-blue)](docs/RELEASE_NOTES_v1.5.1.md)
[![Maintainer](https://img.shields.io/badge/Maintainer-CyberNomad-7C3AED)](https://github.com/hanlalaibrahim-cn)

**Created and maintained by [CyberNomad](https://github.com/hanlalaibrahim-cn) · Hanlala Ibrahim**

</div>

---

## ✨ What is PhishGuard?

PhishGuard Intelligence helps security learners, analysts and defenders investigate suspicious URLs, emails and files from one local application. It combines explainable URL signals, email inspection, threat-intelligence context, attachment metadata and case-oriented workflows.

It is designed as a defensive analysis assistant—not as a guarantee that a URL, email or file is safe.

### At a glance

| Capability | Description |
|---|---|
| 🔎 URL investigation | Normalisation, structural features, risk indicators and explainable findings |
| ✉️ Email investigation | Analyse pasted email content and local `.eml` files |
| 📎 Attachment inspection | Inspect file metadata and hashes without executing attachments |
| 🧠 Threat intelligence | Brand, domain, infrastructure and content signals |
| 🗂️ Case management | Organise investigation evidence and case records |
| 📊 Reports | Export investigation results for review |
| 🖥️ Web dashboard | Local browser-based graphical interface |
| ⌨️ CLI | Scriptable commands for URL, email, attachment, sandbox and case workflows |
| 🔌 Local API | FastAPI endpoints for supported analysis workflows |

## 🖼️ Interface

The dashboard is served locally by the FastAPI application. Start the server using the instructions below and open `http://127.0.0.1:8081` in your browser.

> Add current screenshots to `docs/images/` and update this section when you prepare your public repository. Do not publish screenshots containing real email addresses, private URLs, API keys or investigation evidence.

## 🚀 Installation

### Requirements

- Python **3.10 or newer**
- pip
- Windows, Linux or macOS
- Internet access only when installing dependencies or using optional external integrations

### Windows — PowerShell

```powershell
# 1. Extract the project archive and enter the project folder
cd .\PhishGuard-Intelligence

# 2. Create a virtual environment
py -3.11 -m venv .venv

# 3. Activate it
.\.venv\Scripts\Activate.ps1

# 4. Upgrade pip
python -m pip install --upgrade pip

# 5. Install PhishGuard and its development tools
python -m pip install -e ".[dev]"

# 6. Verify the CLI
python -m phishguard --help
```

If PowerShell blocks environment activation, use Command Prompt:

```cmd
.venv\Scripts\activate.bat
```

### Linux / macOS

```bash
cd PhishGuard-Intelligence
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e ".[dev]"
python -m phishguard --help
```

### Optional integrations

Install YARA support when you intend to use the optional YARA integration:

```bash
python -m pip install -e ".[antivirus]"
```

The Python YARA package is not an antivirus engine. A separate, correctly configured scanning service is required for antivirus scanning. External services such as CAPE must be installed and configured independently.

## ▶️ Run PhishGuard

### Start the web dashboard

From the project root, with the virtual environment active:

```bash
python -m uvicorn phishguard.api.main:app --host 127.0.0.1 --port 8081
```

Open:

```text
http://127.0.0.1:8081
```

Stop the server with `Ctrl+C`.

**Local-only by default:** keep the server bound to `127.0.0.1`. Do not expose it to a LAN or the public internet without adding and validating authentication, access controls, TLS termination, rate limiting and deployment-specific protections.

### Use the CLI

```bash
# General help
python -m phishguard --help

# URL command help
python -m phishguard url --help

# Investigate a URL
python -m phishguard url analyze "https://example.com"

# Email command help
python -m phishguard email --help

# Analyse an email file (replace with a real local .eml path)
python -m phishguard email analyze --file "C:\path\to\message.eml"

# Attachment command help
python -m phishguard attachment --help

# Case command help
python -m phishguard case --help
```

After editable installation, the `phishguard` command may also be available directly:

```bash
phishguard --help
```

If Windows reports that `phishguard` is not recognised, use `python -m phishguard` or add your Python environment's `Scripts` directory to `PATH`.

## 🧭 Typical workflow

1. Open the local dashboard or CLI.
2. Submit a suspicious URL, paste an email or select a local `.eml` file.
3. Review findings, risk indicators and supporting evidence.
4. Inspect attachment metadata and hashes where relevant.
5. Save findings to a case and export a report.
6. Validate important findings using trusted security tools and independent evidence.

## 🏗️ Project structure

```text
PhishGuard-Intelligence/
├── phishguard/
│   ├── api/                 # FastAPI application and routes
│   ├── core/                # URL feature extraction and scoring
│   ├── dataset/             # Local dataset preparation
│   ├── intelligence/        # Email, domain, brand and threat analysis
│   ├── models/              # Model training utilities
│   ├── operations/          # Attachments, cases and sandbox integrations
│   ├── reports/             # Report generation
│   └── static/              # Dashboard HTML, CSS and JavaScript
├── data/
│   └── threat_feeds/        # Local operator-managed threat feed
├── docs/                    # Architecture, reviews and release notes
├── scripts/                 # Dataset and feed utilities
├── tests/                   # Automated tests
├── .github/                 # CI, issue templates and Dependabot
├── pyproject.toml           # Package metadata and dependencies
├── requirements.txt         # Runtime dependency list
├── LICENSE                  # MIT licence for project-authored material
├── NOTICE.md                # Attribution and scope notes
└── README.md
```

## 🔐 Security and safety

PhishGuard is intended for authorised defensive investigation. Treat all submitted URLs, messages and files as untrusted input.

- URL analysis is designed not to fetch the submitted target by default.
- Optional network enrichment has additional restrictions and should be reviewed before enabling.
- Email content and attachment names are untrusted and must be rendered safely.
- Attachments are inspected as data; do not execute suspicious files.
- A file hash identifies content; it does **not** prove that a file is benign.
- A missing or unavailable antivirus integration must never be interpreted as a clean scan.
- Do not upload confidential messages, customer data or incident evidence to external services unless authorised.
- Keep the API bound to localhost unless a hardened deployment design is in place.

See [SECURITY.md](SECURITY.md) for vulnerability reporting and [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for design details.

## 🧪 Tests and development

Install development dependencies:

```bash
python -m pip install -e ".[dev]"
```

Run the test suite:

```bash
python -m pytest -q
```

Compile Python sources:

```bash
python -m compileall -q phishguard scripts
```

Check the CLI:

```bash
python -m phishguard --help
```

See [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request.

## ⚖️ Licence, authorship and provenance

PhishGuard Intelligence is created and maintained by **CyberNomad (Hanlala Ibrahim)**.

The MIT licence in this repository applies to project-authored material to the extent the project author has the rights to license it. Third-party dependencies, data, models and externally sourced materials remain subject to their own terms. See:

- [LICENSE](LICENSE)
- [NOTICE.md](NOTICE.md)


## 🤝 Contributing

Bug reports, feature suggestions, documentation improvements and pull requests are welcome. Please read [CONTRIBUTING.md](CONTRIBUTING.md) and follow the [Code of Conduct](CODE_OF_CONDUCT.md).

## 📣 Support

- Bug reports: GitHub Issues
- Security issues: follow [SECURITY.md](SECURITY.md)
- General guidance: [SUPPORT.md](SUPPORT.md)

## 👤 Creator

<div align="center">

### CyberNomad

**Hanlala Ibrahim**  
Creator · Lead Developer · Maintainer

[GitHub](https://github.com/hanlalaibrahim-cn)

</div>

---

<div align="center">

**PhishGuard Intelligence — investigate with evidence, respond with confidence.**

</div>

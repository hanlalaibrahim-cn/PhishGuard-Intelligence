"""Cross-platform PhishGuard command-line interface."""
from __future__ import annotations
import argparse, csv, html, json, sys, textwrap, shutil
from pathlib import Path
from email import policy
from email.parser import BytesParser
from phishguard import __version__
from phishguard.core.scoring import analyze_url
from phishguard.intelligence.email_analysis import analyze_email
from phishguard.reports.export import export_html
from phishguard.operations.attachments import inspect_file, scan_file
from phishguard.operations.email_files import extract_attachments
from phishguard.operations.gateway import load_gateway_evidence
from phishguard.operations import sandbox as sandbox_ops
from phishguard.operations.cases import create_case, add_evidence, get_case


# Human-readable terminal presentation. Detection results remain unchanged.
class _Style:
    enabled = bool(getattr(sys.stdout, "isatty", lambda: False)()) and "NO_COLOR" not in __import__("os").environ
    RESET = "\033[0m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    RED = "\033[31m"
    YELLOW = "\033[33m"
    GREEN = "\033[32m"
    CYAN = "\033[36m"

    @classmethod
    def paint(cls, value, code):
        return f"{code}{value}{cls.RESET}" if cls.enabled else str(value)


def _terminal_width():
    return max(58, min(88, shutil.get_terminal_size((80, 24)).columns))


def _rule(char="─"):
    return char * _terminal_width()


def _section(title):
    print("\n" + _Style.paint(f"  {title.upper()}", _Style.BOLD))
    print(_Style.paint("  " + _rule(), _Style.DIM))


def _wrapped(label, value, indent=2):
    prefix = " " * indent + f"{label:<24}: "
    subsequent = " " * (indent + 27)
    width = max(24, _terminal_width() - len(prefix))
    value = "Not available" if value is None or value == "" else _human(value)
    lines = textwrap.wrap(value, width=width, break_long_words=True, break_on_hyphens=False) or [""]
    print(prefix + lines[0])
    for line in lines[1:]:
        print(subsequent + line)


def _human(value):
    if value is None:
        return "Not available"
    if isinstance(value, bool):
        return "Yes" if value else "No"
    if isinstance(value, list):
        return ", ".join(str(x) for x in value) if value else "None"
    if isinstance(value, dict):
        return "; ".join(f"{k}: {_human(v)}" for k, v in value.items())
    return str(value)


def _risk_color(level):
    return {"critical": _Style.RED, "high": _Style.RED, "medium": _Style.YELLOW, "low": _Style.GREEN, "info": _Style.CYAN, "informational": _Style.CYAN}.get(str(level).lower(), _Style.DIM)


def _classification(value):
    return {
        "likely_phishing": "LIKELY PHISHING - HIGH-CONFIDENCE INDICATORS",
        "suspicious_needs_review": "SUSPICIOUS - NEEDS REVIEW",
        "no_strong_indicators": "NO STRONG INDICATORS IDENTIFIED",
    }.get(value, str(value or "ANALYSIS COMPLETED").replace("_", " ").upper())


def _print_banner():
    width = min(72, _terminal_width())
    inner = width - 4
    def row(text=""):
        text = str(text)
        if len(text) > inner:
            text = text[:inner - 1] + "…"
        return "║ " + text.ljust(inner) + " ║"
    border = "╔" + "═" * (width - 2) + "╗"
    middle = "╠" + "═" * (width - 2) + "╣"
    bottom = "╚" + "═" * (width - 2) + "╝"
    lines = [border, row(), row("PHISHGUARD INTELLIGENCE".center(inner)), row("Advanced Phishing Detection & Threat Investigation".center(inner)), row(), middle, row(f"Maintained by : CyberNomad-HA"), row(f"Version   : {__version__}"), row(f"Commands  : url | email | attachment | sandbox | case"), row(), row("Type 'phishguard --help' to view available commands."), bottom]
    print(_Style.paint("\n".join(lines), _Style.CYAN))


def _print_findings(items):
    if not items:
        print("  No significant findings were reported by this analysis.")
        return
    for index, item in enumerate(items, 1):
        severity = str(item.get("severity", "info")).upper()
        color = _risk_color(severity.lower())
        code = item.get("code", item.get("indicator", "finding"))
        detail = item.get("detail", item.get("description", "No description supplied."))
        print("\n  " + _Style.paint(f"[{severity}]", color) + f" {index:02d}. {str(code).replace('_', ' ').title()}")
        print(textwrap.fill(str(detail), width=max(30, _terminal_width() - 6), initial_indent="      ", subsequent_indent="      "))
        if "points" in item:
            print(f"      Risk contribution : {item['points']} points")


def _print_report_header(title):
    print(_Style.paint("\nPHISHGUARD INTELLIGENCE", _Style.CYAN))
    print(f"{title}  |  Maintained by CyberNomad-HA  |  v{__version__}")
    print(_Style.paint(_rule(), _Style.DIM))


def _print_url_report(data):
    _print_report_header("URL SECURITY INVESTIGATION")
    _section("URL Security Investigation")
    _wrapped("Submitted URL", data.get("submitted_url"))
    _wrapped("Normalized URL", data.get("normalized_url"))
    _wrapped("Hostname", data.get("hostname"))
    domain = data.get("engines", {}).get("domain_intelligence", {})
    _wrapped("Domain", domain.get("registrable_domain"))
    _wrapped("Reserved test domain", domain.get("is_reserved_test_domain"))
    _section("Security Verdict")
    level = str(data.get("risk_level", "unknown")).upper()
    _wrapped("Classification", _Style.paint(_classification(data.get("classification")), _risk_color(level.lower())))
    _wrapped("Risk score", f"{data.get('risk_score', 'N/A')} / 100")
    _wrapped("Risk level", _Style.paint(level, _risk_color(level.lower())))
    recommendation = {"critical":"Treat as malicious; isolate and escalate.", "high":"Do not interact; escalate for investigation.", "medium":"Review carefully before interacting.", "low":"No strong indicators found; do not treat this as a safety guarantee."}.get(level.lower(), "Review the findings and limitations.")
    _wrapped("Recommended action", recommendation)
    _section("Executive Summary")
    all_findings = data.get("evidence", [])
    findings = [item for item in all_findings if item.get("points", 0) > 0 or item.get("severity", "info") != "info"]
    informational = [item for item in all_findings if item not in findings]
    if findings:
        print("  PhishGuard identified " + str(len(findings)) + " risk indicator(s) that contributed to this triage result.")
        print("  The score is a prioritization aid, not a probability of phishing.")
    else:
        print("  No significant suspicious indicators were identified by the configured checks.")
    _section("Detected Security Indicators")
    _print_findings(findings)
    if informational:
        _section("Informational Observations")
        _print_findings(informational)
    _section("Engine Analysis")
    engines = data.get("engines", {})
    engine_labels = [("brand_intelligence", "Brand intelligence"), ("unicode_security", "Unicode security"), ("infrastructure_intelligence", "Infrastructure analysis"), ("domain_intelligence", "Domain intelligence"), ("threat_intelligence", "Threat intelligence"), ("ml_intelligence", "Machine learning"), ("web_content", "Web content analysis")]
    for key, label in engine_labels:
        item = engines.get(key, {})
        if key == "brand_intelligence":
            status = f"Recognized {item['recognized_brand']}" if item.get("recognized_brand") else "No brand match"
            if item.get("impersonation_suspected"): status = "Possible brand impersonation"
        elif key == "unicode_security": status = "Suspicious Unicode indicators found" if item.get("evidence") else "No Unicode indicators"
        elif key == "infrastructure_intelligence": status = "Dual-use infrastructure indicator found" if item.get("evidence") else "No configured indicators"
        elif key == "domain_intelligence": status = "Enrichment performed" if item.get("enrichment_performed") else "Passive analysis only; enrichment not performed"
        elif key == "threat_intelligence": status = "Local feed match" if item.get("matched") else f"No local match ({item.get('entries_loaded', 0)} entries loaded)"
        elif key == "ml_intelligence": status = f"Model available: {item.get('model_name')}" if item.get("available") else "Unavailable - no trained model installed"
        else: status = "Available" if item.get("available") else "Not performed; supplied HTML is required"
        _wrapped(label, status)
    _print_limitations(data.get("limitations", []))
    _print_footer()


def _print_email_report(data):
    _print_report_header("EMAIL SECURITY INVESTIGATION")
    _section("Email Security Investigation")
    for label, key in [("Subject", "subject"), ("From", "from"), ("From domain", "from_domain"), ("Reply-To", "reply_to"), ("Date", "date"), ("Message ID", "message_id")]:
        _wrapped(label, data.get(key))
    _section("Security Verdict")
    level = str(data.get("risk_level", "unknown")).upper()
    _wrapped("Classification", _Style.paint(_classification(data.get("classification")), _risk_color(level.lower())))
    _wrapped("Risk score", f"{data.get('risk_score', 'N/A')} / 100")
    _wrapped("Risk level", _Style.paint(level, _risk_color(level.lower())))
    _section("Investigation Findings")
    _print_findings(data.get("evidence", []))
    engines = data.get("engines", {})
    _section("Email Authentication & Content")
    auth = engines.get("email_authentication", {})
    _wrapped("SPF claim", auth.get("claims", {}).get("spf"))
    _wrapped("DKIM claim", auth.get("claims", {}).get("dkim"))
    _wrapped("DMARC claim", auth.get("claims", {}).get("dmarc"))
    _wrapped("Authentication note", auth.get("interpretation"))
    links = engines.get("url_intelligence", {})
    _wrapped("Links found", links.get("links_found", 0))
    _wrapped("Links analyzed", links.get("links_analyzed", 0))
    attachments = engines.get("attachment_analysis", {}).get("attachments", [])
    _wrapped("Attachments found", len(attachments))
    for item in attachments:
        _wrapped("Attachment", f"{item.get('filename')} ({item.get('size_bytes')} bytes; SHA-256 {item.get('sha256')})", indent=4)
    _print_limitations(data.get("limitations", []))
    _print_footer()


def _print_attachment_report(data):
    _print_report_header("ATTACHMENT SECURITY INVESTIGATION")
    _section("Attachment Security Investigation")
    for label, key in [("Filename", "filename"), ("File path", "path"), ("File size", "size_bytes"), ("Extension", "extension"), ("Detected type", "detected_type"), ("SHA-256", "sha256")]:
        _wrapped(label, data.get(key))
    verdict = data.get("antivirus_verdict")
    if verdict:
        _section("Scanner Verdict")
        labels = {"malicious_or_rule_matched":"DETECTION - MALICIOUS OR RULE MATCHED", "no_detection_by_available_engines":"NO DETECTION BY AVAILABLE ENGINES", "not_scanned":"NOT SCANNED", "inconclusive":"INCONCLUSIVE"}
        color = _risk_color("high" if verdict == "malicious_or_rule_matched" else "low" if verdict == "no_detection_by_available_engines" else "medium")
        print("  Result : " + _Style.paint(labels.get(verdict, verdict.upper()), color))
        for name, engine in data.get("antivirus_engines", {}).items():
            _wrapped(name.upper(), f"{engine.get('status', 'unknown')} - {engine.get('detail', engine.get('backend', ''))}")
    _section("Detected Findings")
    _print_findings(data.get("findings", []))
    _wrapped("Execution performed", data.get("execution_performed", False))
    _wrapped("Extraction performed", data.get("extraction_performed", False))
    _print_limitations(data.get("limitations", []))
    _print_footer()


def _print_limitations(items):
    if not items:
        return
    _section("Important Limitations")
    for item in items:
        print(textwrap.fill("  - " + str(item), width=max(30, _terminal_width() - 2), subsequent_indent="    "))


def _print_footer():
    print("\n  " + _Style.paint(_rule(), _Style.DIM))
    print("  " + _Style.paint("PHISHGUARD INTELLIGENCE  |  Maintained by CyberNomad-HA", _Style.CYAN))
    print("  " + _Style.paint("Advanced Phishing Detection & Threat Investigation", _Style.DIM))


def _print_case_report(data):
    case = data.get("case", data)
    _print_report_header("SOC CASE MANAGEMENT")
    _section("Case Information")
    for label, key in [("Case ID", "case_id"), ("Title", "title"), ("Status", "status"), ("Created", "created_at")]:
        if key in case:
            _wrapped(label, case.get(key))
    evidence = data.get("evidence", [])
    _wrapped("Evidence items", len(evidence))
    if evidence:
        _section("Evidence Register")
        for index, item in enumerate(evidence, 1):
            result = item.get("result", {})
            summary = result.get("classification") or result.get("antivirus_verdict") or "Analysis stored"
            if result.get("risk_score") is not None:
                summary += f" (risk {result['risk_score']}/100)"
            print(f"  {index:02d}. {item.get('kind', 'evidence').upper()} - {item.get('source', 'Unknown source')}")
            _wrapped("Assessment", summary, indent=4)
            _wrapped("SHA-256", item.get("sha256"), indent=4)
            _wrapped("Added", item.get("created_at"), indent=4)
    _print_footer()


def _print_report(data, kind="generic"):
    if isinstance(data, dict) and isinstance(data.get("results"), list) and "total" in data:
        _section("Batch Investigation Summary")
        results = data.get("results", [])
        _wrapped("Items processed", data.get("total", len(results)))
        errors = sum(1 for item in results if item.get("error"))
        _wrapped("Items with errors", errors)
        for index, item in enumerate(results, 1):
            nested = item.get("result", item)
            target = item.get("file") or nested.get("submitted_url") or nested.get("filename") or nested.get("path") or "Item"
            verdict = nested.get("classification") or nested.get("antivirus_verdict") or ("ERROR" if item.get("error") else "Completed")
            score = nested.get("risk_score")
            suffix = f" | Risk {score}/100" if score is not None else ""
            print(f"  {index:03d}. {target}\n       {str(verdict).replace('_', ' ').upper()}{suffix}")
            if item.get("error"):
                print("       Error: " + str(item["error"]))
        _print_footer()
        return
    if kind == "url": return _print_url_report(data)
    if kind == "email": return _print_email_report(data)
    if kind == "attachment": return _print_attachment_report(data)
    if isinstance(data, dict) and "risk_score" in data and "submitted_url" in data: return _print_url_report(data)
    if isinstance(data, dict) and data.get("analysis_type") == "email": return _print_email_report(data)
    if isinstance(data, dict) and ("sha256" in data or "antivirus_verdict" in data): return _print_attachment_report(data)
    _print_report_header("OPERATION SUMMARY")
    _section("PhishGuard Operation")
    for key, value in data.items() if isinstance(data, dict) else [("Result", data)]:
        label = key.replace("_", " ").title()
        if isinstance(value, dict):
            _wrapped(label, f"{len(value)} detail field(s)")
            for subkey, subvalue in value.items():
                if isinstance(subvalue, (dict, list)):
                    _wrapped(subkey.replace("_", " ").title(), f"{len(subvalue)} item(s) / detail field(s)", indent=4)
                else:
                    _wrapped(subkey.replace("_", " ").title(), subvalue, indent=4)
        elif isinstance(value, list):
            _wrapped(label, f"{len(value)} item(s)")
        else:
            _wrapped(label, value)
    _print_footer()


def _write_json(data,path):
    p=Path(path); p.parent.mkdir(parents=True,exist_ok=True); p.write_text(json.dumps(data,indent=2,ensure_ascii=False,default=str),encoding='utf-8'); return p
def _write_html(data,path,title='PhishGuard Investigation Report'):
    p=Path(path); p.parent.mkdir(parents=True,exist_ok=True)
    rows=[]
    for key,value in data.items():
        if key in {'evidence','findings','limitations'}: continue
        rows.append(f'<tr><th>{html.escape(str(key))}</th><td><pre>{html.escape(json.dumps(value,ensure_ascii=False,indent=2,default=str))}</pre></td></tr>')
    evidence=data.get('evidence',data.get('findings',[]))
    ev=''.join(f'<li><b>{html.escape(str(x.get("code","finding")))}</b> — {html.escape(str(x.get("detail",x)))}</li>' for x in evidence) or '<li>No findings supplied.</li>'
    doc='<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>'+html.escape(title)+'</title><style>body{font:15px system-ui;background:#111;color:#eee;max-width:1050px;margin:32px auto;padding:0 20px}h1{font-size:25px}table{width:100%;border-collapse:collapse}th,td{border-bottom:1px solid #333;padding:10px;text-align:left;vertical-align:top}th{width:190px;color:#aaa}pre{white-space:pre-wrap;overflow-wrap:anywhere;margin:0}li{margin:9px 0}section{border:1px solid #333;border-radius:10px;padding:18px;margin:18px 0}</style></head><body><h1>'+html.escape(title)+'</h1><section><h2>Summary</h2><table>'+''.join(rows)+'</table></section><section><h2>Evidence / findings</h2><ul>'+ev+'</ul></section><p style="color:#999">PhishGuard is an analyst triage aid. Results are not a guarantee of safety.</p></body></html>'
    p.write_text(doc,encoding='utf-8'); return p

def _load_email(path=None, use_stdin=False):
    if use_stdin: raw=sys.stdin.read()
    elif path:
        p=Path(path).expanduser()
        if p.is_symlink() or not p.is_file(): raise ValueError('Email input must be a regular local file')
        if p.stat().st_size>2_000_000: raise ValueError('Email file exceeds the 2 MB limit')
        raw=p.read_text(encoding='utf-8',errors='replace')
    else: raise ValueError('Provide --file or --stdin')
    if not raw.strip(): raise ValueError('Email input is empty')
    return raw

def _add_common_output(p):
    p.add_argument('--json',dest='json_path',help='Write JSON report')
    p.add_argument('--html',dest='html_path',help='Write HTML report')

def build_parser():
    p=argparse.ArgumentParser(prog='phishguard',description='PhishGuard Intelligence - defensive phishing and malware triage',epilog='Maintained by CyberNomad-HA | Human-readable reports by default; use --json to export structured data.')
    p.add_argument('--version',action='version',version=f'%(prog)s {__version__}')
    top=p.add_subparsers(dest='area',required=True)
    # URL
    url=top.add_parser('url',help='URL and domain investigation'); us=url.add_subparsers(dest='action',required=True)
    ua=us.add_parser('analyze',help='Analyse one URL without fetching it'); ua.add_argument('url'); ua.add_argument('--enrich',action='store_true',help='Opt in to DNS/TLS/RDAP enrichment'); _add_common_output(ua)
    ub=us.add_parser('batch',help='Analyse URLs from a text file'); ub.add_argument('--input',required=True); ub.add_argument('--enrich',action='store_true'); ub.add_argument('--json',dest='json_path'); ub.add_argument('--csv',dest='csv_path')
    # Email
    email=top.add_parser('email',help='Email header, body, URL and attachment metadata investigation'); es=email.add_subparsers(dest='action',required=True)
    ea=es.add_parser('analyze',help='Analyse an .eml or text file'); src=ea.add_mutually_exclusive_group(required=True); src.add_argument('--file'); src.add_argument('--stdin',action='store_true'); ea.add_argument('--enrich',action='store_true'); ea.add_argument('--gateway-evidence',help='Verify signed trusted mail-gateway JSON evidence'); ea.add_argument('--extract-attachments-to',help='Explicitly extract bounded attachments to this directory'); ea.add_argument('--scan-attachments',action='store_true',help='Run available AV/YARA scanners on extracted attachments'); ea.add_argument('--yara-rules'); _add_common_output(ea)
    eb=es.add_parser('batch',help='Analyse .eml files in a directory'); eb.add_argument('--input',required=True); eb.add_argument('--enrich',action='store_true'); eb.add_argument('--json',dest='json_path')
    # Attachments
    att=top.add_parser('attachment',help='Safe attachment inspection and AV scanning'); ats=att.add_subparsers(dest='action',required=True)
    ai=ats.add_parser('inspect',help='Inspect metadata and hash without executing'); ai.add_argument('file'); _add_common_output(ai)
    asc=ats.add_parser('scan',help='Run available ClamAV/YARA engines'); asc.add_argument('file'); asc.add_argument('--yara-rules'); asc.add_argument('--timeout',type=int,default=120); _add_common_output(asc)
    ab=ats.add_parser('batch',help='Scan regular files in a directory'); ab.add_argument('--input',required=True); ab.add_argument('--yara-rules'); ab.add_argument('--timeout',type=int,default=120); ab.add_argument('--json',dest='json_path')
    # Sandbox
    sb=top.add_parser('sandbox',help='Submit and retrieve analysis from a separately isolated CAPE service'); sbs=sb.add_subparsers(dest='action',required=True)
    scheck=sbs.add_parser('check',help='Check configured sandbox API');
    ssubmit=sbs.add_parser('submit',help='Explicitly upload a sample to the configured sandbox'); ssubmit.add_argument('file'); ssubmit.add_argument('--confirm-upload',action='store_true',help='Required: confirms transfer of this file to the configured sandbox')
    sstatus=sbs.add_parser('status'); sstatus.add_argument('task_id')
    sreport=sbs.add_parser('report'); sreport.add_argument('task_id'); sreport.add_argument('--output')
    # Case management
    case=top.add_parser('case',help='Local SOC case and evidence management'); cs=case.add_subparsers(dest='action',required=True)
    cc=cs.add_parser('create'); cc.add_argument('--title',required=True)
    ca=cs.add_parser('add'); ca.add_argument('case_id'); ca.add_argument('--type',choices=['url','email','attachment'],required=True); ca.add_argument('--input',required=True); ca.add_argument('--enrich',action='store_true'); ca.add_argument('--yara-rules')
    cv=cs.add_parser('view'); cv.add_argument('case_id')
    cr=cs.add_parser('report'); cr.add_argument('case_id'); cr.add_argument('--format',choices=['json','html'],default='json'); cr.add_argument('--output',required=True)
    return p

def run(args):
    if args.area=='url' and args.action=='analyze':
        result=analyze_url(args.url,enrich=args.enrich); _print_report(result, "url")
        if args.json_path: _write_json(result,args.json_path)
        if args.html_path: export_html(result,Path(args.html_path))
        return 0
    if args.area=='url' and args.action=='batch':
        source=Path(args.input).expanduser()
        if source.is_symlink() or not source.is_file(): raise ValueError('URL input must be a regular file')
        lines=source.read_text(encoding='utf-8').splitlines(); urls=[x.strip() for x in lines if x.strip() and not x.lstrip().startswith('#')]
        if len(urls)>5000: raise ValueError('Batch is limited to 5,000 URLs')
        results=[]
        for item in urls:
            try: results.append(analyze_url(item,enrich=args.enrich))
            except Exception as e: results.append({'submitted_url':item,'error':str(e)})
        _print_report({'total':len(results),'results':results})
        if args.json_path: _write_json({'total':len(results),'results':results},args.json_path)
        if args.csv_path:
            out=Path(args.csv_path); out.parent.mkdir(parents=True,exist_ok=True)
            with out.open('w',newline='',encoding='utf-8') as f:
                w=csv.DictWriter(f,fieldnames=['submitted_url','hostname','classification','risk_level','risk_score','error']); w.writeheader(); w.writerows([{k:r.get(k) for k in w.fieldnames} for r in results])
        return 0
    if args.area=='email' and args.action=='analyze':
        raw=_load_email(args.file,args.stdin); result=analyze_email(raw,enrich=args.enrich)
        if args.scan_attachments and not args.extract_attachments_to: raise ValueError('--scan-attachments requires --extract-attachments-to DIR')
        if args.extract_attachments_to:
            extracted=extract_attachments(raw,args.extract_attachments_to)
            result['extracted_attachments']=extracted
            if args.scan_attachments:
                result['attachment_scans']=[scan_file(x['saved_as'],yara_rules=args.yara_rules) for x in extracted]
        if args.gateway_evidence: result['trusted_gateway_evidence']=load_gateway_evidence(args.gateway_evidence,raw)
        _print_report(result, "email")
        if args.json_path: _write_json(result,args.json_path)
        if args.html_path: _write_html(result,args.html_path,'PhishGuard Email Investigation')
        return 0
    if args.area=='email' and args.action=='batch':
        folder=Path(args.input).expanduser().resolve(strict=True)
        if not folder.is_dir(): raise ValueError('--input must be a directory')
        files=sorted(x for x in folder.glob('*.eml') if x.is_file() and not x.is_symlink())
        if len(files)>500: raise ValueError('Email batch is limited to 500 .eml files')
        results=[]
        for f in files:
            try: results.append({'file':f.name,'result':analyze_email(_load_email(f),enrich=args.enrich)})
            except Exception as e: results.append({'file':f.name,'error':str(e)})
        data={'total':len(results),'results':results}; _print_report(data)
        if args.json_path: _write_json(data,args.json_path)
        return 0
    if args.area=='attachment' and args.action in {'inspect','scan'}:
        result=inspect_file(args.file) if args.action=='inspect' else scan_file(args.file,args.timeout,args.yara_rules)
        _print_report(result, "attachment")
        if args.json_path: _write_json(result,args.json_path)
        if args.html_path: _write_html(result,args.html_path,'PhishGuard Attachment Investigation')
        return 2 if result.get('antivirus_verdict') == 'malicious_or_rule_matched' else 3 if result.get('antivirus_verdict') in {'not_scanned','inconclusive'} else 0
    if args.area=='attachment' and args.action=='batch':
        folder=Path(args.input).expanduser().resolve(strict=True)
        if not folder.is_dir(): raise ValueError('--input must be a directory')
        files=sorted(x for x in folder.iterdir() if x.is_file() and not x.is_symlink())
        if len(files)>500: raise ValueError('Attachment batch is limited to 500 files')
        results=[]
        for f in files:
            try: results.append(scan_file(f,args.timeout,args.yara_rules))
            except Exception as e: results.append({'filename':f.name,'error':str(e)})
        data={'total':len(results),'results':results}; _print_report(data)
        if args.json_path: _write_json(data,args.json_path)
        return 0
    if args.area=='sandbox':
        if args.action=='check':
            from phishguard.operations.sandbox import _config
            base,token=_config(); service=sandbox_ops.check(); data={'configured':True,'api_base':base,'authentication_configured':bool(token),'service_response':service,'sample_execution_local':False}; _print_report(data); return 0
        if args.action=='submit': data=sandbox_ops.submit(args.file,args.confirm_upload)
        elif args.action=='status': data=sandbox_ops.status(args.task_id)
        else:
            data=sandbox_ops.report(args.task_id)
            if args.output: _write_json(data,args.output)
        _print_report(data); return 0
    if args.area=='case':
        if args.action=='create': data=create_case(args.title); _print_report(data); return 0
        if args.action=='view': _print_report(get_case(args.case_id)); return 0
        if args.action=='add':
            if args.type=='url': result=analyze_url(args.input,enrich=args.enrich); digest=None
            elif args.type=='email':
                raw=_load_email(args.input); result=analyze_email(raw,enrich=args.enrich); import hashlib; digest=hashlib.sha256(raw.encode()).hexdigest()
            else: result=scan_file(args.input,yara_rules=args.yara_rules); digest=result['sha256']
            item=add_evidence(args.case_id,args.type,args.input,result,digest); _print_report({'added':item,'analysis':result}); return 0
        if args.action=='report':
            data=get_case(args.case_id)
            if args.format=='json': _write_json(data,args.output)
            else: _write_html(data,args.output,'PhishGuard SOC Case Report')
            _print_report({'case_id':args.case_id,'report':str(Path(args.output).resolve())}); return 0
    return 1

def main():
    parser=build_parser()
    if len(sys.argv) == 1:
        _print_banner()
        return 0
    args=parser.parse_args()
    try: return run(args)
    except (ValueError, OSError, RuntimeError) as e:
        print(f'PhishGuard error: {e}',file=sys.stderr); return 2
    except KeyboardInterrupt:
        print('PhishGuard: operation interrupted.',file=sys.stderr); return 130

if __name__=='__main__': raise SystemExit(main())

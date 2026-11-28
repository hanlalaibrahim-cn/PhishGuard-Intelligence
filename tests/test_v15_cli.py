import hashlib, hmac, json
from pathlib import Path

import pytest
from phishguard.cli import build_parser, run
from phishguard.operations.attachments import inspect_file, scan_file
from phishguard.operations.cases import create_case, add_evidence, get_case
from phishguard.operations.gateway import load_gateway_evidence
from phishguard.operations.sandbox import SandboxError, _valid_task_id, _config


def test_cli_has_v15_command_groups():
    parser = build_parser()
    for args in (["url","analyze","https://example.com"], ["email","analyze","--file","mail.eml"], ["attachment","scan","sample.pdf"], ["sandbox","check"], ["case","create","--title","test"]):
        parsed = parser.parse_args(args)
        assert parsed.area in {"url","email","attachment","sandbox","case"}


def test_attachment_inspection_hashes_without_execution(tmp_path):
    sample = tmp_path / "invoice.pdf.exe"
    sample.write_bytes(b"MZ" + b"sample executable marker")
    result = inspect_file(sample)
    assert result["sha256"] == hashlib.sha256(sample.read_bytes()).hexdigest()
    assert result["detected_type"] == "PE/DOS executable"
    assert result["execution_performed"] is False
    assert {x["code"] for x in result["findings"]} >= {"executable_or_active_extension", "double_extension"}


def test_attachment_scan_does_not_claim_clean_without_scanner(tmp_path, monkeypatch):
    sample = tmp_path / "plain.txt"
    sample.write_text("hello", encoding="utf-8")
    monkeypatch.setattr("phishguard.operations.attachments.shutil.which", lambda _: None)
    result = scan_file(sample)
    assert result["antivirus_verdict"] == "not_scanned"
    assert result["antivirus_engines"]["clamav"]["status"] == "not_installed"


def test_case_store_adds_and_reads_evidence(tmp_path):
    db = tmp_path / "cases.sqlite3"
    case = create_case("Suspicious email", db)
    added = add_evidence(case["case_id"], "url", "https://example.test", {"risk_score": 50}, db=db)
    view = get_case(case["case_id"], db)
    assert added["case_id"] == case["case_id"]
    assert view["evidence"][0]["result"]["risk_score"] == 50


def test_case_rejects_unknown_case(tmp_path):
    with pytest.raises(ValueError):
        add_evidence("PG-NOTREAL", "url", "x", {}, db=tmp_path / "db.sqlite")


def test_gateway_requires_trusted_id_hmac_and_message_id(tmp_path, monkeypatch):
    raw = "From: analyst@example.com\nMessage-ID: <abc@example.com>\nSubject: test\n\nBody"
    monkeypatch.setenv("PHISHGUARD_TRUSTED_GATEWAYS", "mx01")
    monkeypatch.setenv("PHISHGUARD_GATEWAY_HMAC_SECRET", "test-secret")
    data = {"gateway_id":"mx01", "message_id":"<abc@example.com>", "received_at":"2026-11-28T00:00:00Z", "authentication":{"spf":"pass","dkim":"pass","dmarc":"fail"}}
    canonical = json.dumps(data,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode()
    data["signature"] = hmac.new(b"test-secret",canonical,hashlib.sha256).hexdigest()
    evidence = tmp_path / "gateway.json"
    evidence.write_text(json.dumps(data),encoding="utf-8")
    result = load_gateway_evidence(evidence, raw)
    assert result["signature_verified"] is True
    assert result["authentication"]["dmarc"] == "fail"
    data["message_id"] = "<different@example.com>"
    signed = {k:v for k,v in data.items() if k != "signature"}
    canonical = json.dumps(signed,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode()
    data["signature"] = hmac.new(b"test-secret",canonical,hashlib.sha256).hexdigest()
    evidence.write_text(json.dumps(data),encoding="utf-8")
    with pytest.raises(ValueError, match="Message-ID"):
        load_gateway_evidence(evidence, raw)


def test_gateway_rejects_invalid_signature(tmp_path, monkeypatch):
    monkeypatch.setenv("PHISHGUARD_TRUSTED_GATEWAYS", "mx01")
    monkeypatch.setenv("PHISHGUARD_GATEWAY_HMAC_SECRET", "secret")
    data = {"gateway_id":"mx01","message_id":"<x@y.test>","authentication":{"spf":"pass"},"signature":"bad"}
    p=tmp_path/"evidence.json"; p.write_text(json.dumps(data))
    with pytest.raises(ValueError, match="signature"):
        load_gateway_evidence(p,"Message-ID: <x@y.test>\n\nhello")


def test_sandbox_requires_numeric_task_id():
    assert _valid_task_id("123") == "123"
    for value in ("../etc/passwd", "abc", "1/2"):
        with pytest.raises(SandboxError): _valid_task_id(value)


def test_sandbox_requires_configuration(monkeypatch):
    monkeypatch.delenv("PHISHGUARD_CAPE_API_URL", raising=False)
    with pytest.raises(SandboxError, match="not configured"):
        _config()


def test_cli_url_command_runs(capsys):
    args = build_parser().parse_args(["url","analyze","https://www.booking.com"])
    assert run(args) == 0
    output = capsys.readouterr().out
    assert 'Risk score' in output
    assert 'URL SECURITY INVESTIGATION' in output


def test_email_attachment_extraction_is_explicit_and_hashes(tmp_path):
    from phishguard.operations.email_files import extract_attachments
    raw = '''From: sender@example.test
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="b"

--b
Content-Type: text/plain

See attached.
--b
Content-Type: application/octet-stream
Content-Disposition: attachment; filename="invoice.pdf.exe"
Content-Transfer-Encoding: base64

TVpTYW1wbGU=
--b--'''
    items = extract_attachments(raw, tmp_path / 'extracted')
    assert len(items) == 1
    saved = Path(items[0]['saved_as'])
    assert saved.read_bytes() == b'MZSample'
    assert items[0]['execution_performed'] is False
    assert saved.parent == (tmp_path / 'extracted').resolve()


def test_email_attachment_extraction_rejects_existing_collision(tmp_path):
    from phishguard.operations.email_files import extract_attachments
    raw = '''MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="b"

--b
Content-Type: text/plain
Content-Disposition: attachment; filename="a.txt"

hello
--b--'''
    dest=tmp_path/'out'; dest.mkdir()
    first=extract_attachments(raw,dest)
    with pytest.raises(FileExistsError): extract_attachments(raw,dest)


def test_cape_report_uses_v2_report_endpoint(monkeypatch):
    from phishguard.operations import sandbox
    seen = []
    monkeypatch.setenv("PHISHGUARD_CAPE_API_URL", "https://cape.example")
    monkeypatch.setattr(sandbox, "_request", lambda path: seen.append(path) or {"ok": True})
    assert sandbox.report("42") == {"ok": True}
    assert seen == ["apiv2/tasks/get/report/42/"]


def test_cape_status_uses_v2_endpoint(monkeypatch):
    from phishguard.operations import sandbox
    seen = []
    monkeypatch.setenv("PHISHGUARD_CAPE_API_URL", "https://cape.example")
    monkeypatch.setattr(sandbox, "_request", lambda path: seen.append(path) or {"ok": True})
    sandbox.check()
    assert seen == ["apiv2/cuckoo/status/"]


def test_cli_report_is_human_readable_by_default(capsys):
    from phishguard.cli import _print_report
    _print_report({
        "submitted_url": "http://secure-login.example.test/account/verify",
        "normalized_url": "http://secure-login.example.test/account/verify",
        "hostname": "secure-login.example.test",
        "classification": "suspicious_needs_review",
        "risk_score": 32,
        "risk_level": "medium",
        "engines": {"domain_intelligence": {"registrable_domain": "example.test", "is_reserved_test_domain": True}},
        "evidence": [{"code": "unencrypted_http", "detail": "URL uses HTTP rather than HTTPS.", "points": 5, "severity": "medium"}],
        "limitations": ["The submitted URL was not contacted."]
    }, "url")
    output = capsys.readouterr().out
    assert 'SECURITY VERDICT' in output
    assert 'Risk score' in output
    assert '[MEDIUM]' in output
    assert 'Maintained by CyberNomad-HA' in output
    assert '"risk_score"' not in output


def test_cli_startup_banner_has_branding(capsys):
    from phishguard.cli import _print_banner
    _print_banner()
    output = capsys.readouterr().out
    assert 'PHISHGUARD INTELLIGENCE' in output
    assert 'CyberNomad-HA' in output
    assert '1.5.1' in output

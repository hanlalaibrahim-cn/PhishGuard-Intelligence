"""Offline email phishing triage. Never opens links or executes attachments."""
from __future__ import annotations

import hashlib
import ipaddress
import re
from email import policy
from email.parser import Parser
from email.utils import parseaddr
from html.parser import HTMLParser
from urllib.parse import parse_qs, urlsplit

from phishguard.core.scoring import analyze_url
from phishguard.intelligence.domain import passive_domain, enrich_domain
from phishguard.intelligence.brands import analyze_brand, BRANDS

MAX_EMAIL_CHARS = 2_000_000
MAX_LINKS = 100
MAX_MIME_PARTS = 256
URL_RE = re.compile(r"https?://[^\s<>\"'()\]]+", re.I)
DANGEROUS_EXTENSIONS = {
    ".exe", ".scr", ".com", ".pif", ".bat", ".cmd", ".ps1", ".vbs", ".vbe",
    ".js", ".jse", ".wsf", ".wsh", ".hta", ".lnk", ".url", ".iso", ".img",
    ".jar", ".msi", ".dll", ".docm", ".xlsm", ".pptm", ".xll", ".one", ".chm",
}
URGENCY_TERMS = ("urgent", "immediately", "within 24 hours", "act now", "final warning", "suspended", "unusual activity", "verify now", "expires today")
CREDENTIAL_TERMS = ("password", "sign in", "log in", "login", "verify your account", "confirm your identity", "security code", "one-time passcode", "otp", "mfa", "authentication")
PAYMENT_TERMS = ("wire transfer", "bank details", "payment overdue", "invoice attached", "gift card", "pay now", "refund", "payroll", "change bank account")
SECRECY_TERMS = ("do not share", "keep this confidential", "do not tell", "bypass the usual process", "do not contact")
OAUTH_TERMS = ("grant access", "consent", "authorize", "connect your account", "permissions", "admin approval", "admin consent", "approve sign-in", "device code", "pair your device", "enter the code")
HIGH_RISK_SCOPES = ("offline_access", "mail.read", "mail.readwrite", "files.readwrite.all", "sites.fullcontrol.all", "directory.readwrite.all", "user.impersonation", "gmail.modify")


class _LinkParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links: list[str] = []
        self.text: list[str] = []
        self._hidden_depth = 0

    def handle_starttag(self, tag, attrs):
        tag = tag.lower()
        if tag in {"script", "style", "noscript"}:
            self._hidden_depth += 1
        if tag in {"a", "area", "iframe", "form"}:
            values = dict(attrs)
            value = values.get("href") or values.get("src") or values.get("action")
            if value:
                self.links.append(value.strip())

    def handle_endtag(self, tag):
        if tag.lower() in {"script", "style", "noscript"} and self._hidden_depth:
            self._hidden_depth -= 1

    def handle_data(self, data):
        if not self._hidden_depth and data.strip():
            self.text.append(data.strip())


def _domain(address: str) -> str:
    return address.rsplit("@", 1)[-1].strip(" >\t\r\n.").lower() if "@" in address else ""


def _contains(text: str, terms: tuple[str, ...]) -> list[str]:
    lower = text.casefold()
    return [term for term in terms if term in lower]


def _email_parts(message):
    plain, html = [], []
    attachments = []
    for index, part in enumerate(message.walk(), start=1):
        if index > MAX_MIME_PARTS:
            raise ValueError(f"Email contains more than {MAX_MIME_PARTS} MIME parts")
        if part.is_multipart():
            continue
        payload = part.get_payload(decode=True) or b""
        filename = part.get_filename()
        if filename or part.get_content_disposition() == "attachment":
            name = filename or "unnamed-attachment"
            ext = ("." + name.rsplit(".", 1)[-1].lower()) if "." in name else ""
            attachments.append({
                "filename": name,
                "content_type": part.get_content_type(),
                "size_bytes": len(payload),
                "sha256": hashlib.sha256(payload).hexdigest(),
                "extension": ext,
                "dangerous_extension": ext in DANGEROUS_EXTENSIONS,
                "double_extension": bool(re.search(r"\.(pdf|docx?|xlsx?|jpg|png)\.(exe|scr|js|hta|lnk|vbs|bat)$", name, re.I)),
            })
            continue
        try:
            text = payload.decode(part.get_content_charset() or "utf-8", "replace")
        except LookupError:
            text = payload.decode("utf-8", "replace")
        if part.get_content_type() == "text/html":
            html.append(text)
        elif part.get_content_type() == "text/plain":
            plain.append(text)
    return "\n".join(plain), "\n".join(html), attachments


def analyze_email(raw_email: str, enrich: bool = False) -> dict:
    if not isinstance(raw_email, str) or not raw_email.strip():
        raise ValueError("Email content is empty")
    if len(raw_email.encode("utf-8", errors="replace")) > MAX_EMAIL_CHARS:
        raise ValueError("Email exceeds the 2 MB text limit")

    message = Parser(policy=policy.default).parsestr(raw_email, headersonly=False)
    plain, html, attachments = _email_parts(message)
    html_parser = _LinkParser()
    try:
        html_parser.feed(html)
    except Exception:
        pass
    body = "\n".join(x for x in (plain, " ".join(html_parser.text)) if x)
    if not body:
        # Body-only pasted text remains supported; raw MIME headers are not treated as body language.
        body = raw_email.split("\n\n", 1)[-1] if "\n\n" in raw_email else raw_email

    evidence: list[dict] = []
    score = 0
    categories: set[str] = set()

    def add(code: str, detail: str, points: int, severity: str = "medium", category: str = "content", **extra):
        nonlocal score
        score += points
        categories.add(category)
        evidence.append({"code": code, "detail": detail, "points": points, "severity": severity, **extra})

    from_values = message.get_all("From", [])
    reply_values = message.get_all("Reply-To", [])
    return_values = message.get_all("Return-Path", [])
    from_name, from_addr = parseaddr(str(from_values[0])) if from_values else ("", "")
    _, reply_addr = parseaddr(str(reply_values[0])) if reply_values else ("", "")
    _, return_addr = parseaddr(str(return_values[0])) if return_values else ("", "")
    sender_domain, reply_domain, return_domain = _domain(from_addr), _domain(reply_addr), _domain(return_addr)

    if len(from_values) > 1:
        add("multiple_from_headers", "Message contains multiple From headers, which merits header-forensics review.", 22, "high", "identity")
    if from_addr and reply_addr and sender_domain != reply_domain:
        add("reply_to_domain_mismatch", f"Reply-To domain ({reply_domain}) differs from From domain ({sender_domain}).", 28, "high", "identity")
    if from_addr and return_domain and sender_domain != return_domain:
        add("return_path_domain_mismatch", f"Return-Path domain ({return_domain}) differs from From domain ({sender_domain}). This can also occur in legitimate mailing systems.", 10, "medium", "identity")
    if from_name and sender_domain:
        brand = next((x for x in ("microsoft", "paypal", "amazon", "google", "booking", "apple") if x in from_name.casefold()), None)
        sender_brand = analyze_brand(sender_domain) if brand else {"recognized_brand": None}
        if brand and (sender_brand.get("recognized_brand") or "").casefold() != BRANDS[brand]["name"].casefold():
            add("display_name_brand_mismatch", f"Display name references {brand.title()} but sender domain ({sender_domain}) is not recognized in the configured official-domain registry for that brand.", 30, "high", "identity", brand=brand)
    if from_addr and not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", from_addr):
        add("malformed_from_address", "From address is malformed or could not be parsed reliably.", 12, "medium", "identity")

    sender_domain_intelligence = enrich_domain(sender_domain) if (enrich and sender_domain) else passive_domain(sender_domain) if sender_domain else {"status": "not_available", "reason": "Sender domain not supplied"}

    received_headers = [str(x) for x in message.get_all("Received", [])]
    received_ips = []
    for header in received_headers:
        for candidate in re.findall(r"\[?([0-9a-fA-F:.]{3,45})\]?", header):
            try:
                parsed_ip = ipaddress.ip_address(candidate)
                item = {"address": str(parsed_ip), "is_global": parsed_ip.is_global}
                if item not in received_ips:
                    received_ips.append(item)
            except ValueError:
                continue
    if any(not item["is_global"] for item in received_ips):
        add("non_global_received_hop", "Received headers contain private, loopback or reserved IP addresses. Internal mail hops are normal; validate the trusted boundary and header order.", 3, "info", "infrastructure")

    # Authentication-Results are reported as claims only: pasted headers can be forged.
    auth_headers = " ".join(str(x) for x in message.get_all("Authentication-Results", []))
    received_spf = " ".join(str(x) for x in message.get_all("Received-SPF", []))
    auth_text = (auth_headers + " " + received_spf).lower()
    auth_claims = {}
    for mechanism in ("spf", "dkim", "dmarc"):
        match = re.search(rf"\b{mechanism}\s*=\s*(pass|fail|softfail|neutral|none|temperror|permerror)\b", auth_text)
        auth_claims[mechanism] = match.group(1) if match else "not_present"
        if match and match.group(1) in {"fail", "softfail", "permerror"}:
            add(f"{mechanism}_authentication_claim_{match.group(1)}", f"Email headers claim {mechanism.upper()} {match.group(1)}. Confirm this result was added by your trusted receiving mail gateway.", 22 if match.group(1) == "fail" else 12, "high" if match.group(1) == "fail" else "medium", "authentication")
    if not auth_headers and not received_spf:
        auth_note = "No SPF/DKIM/DMARC authentication result headers were supplied. Status is unknown, not failed."
    else:
        auth_note = "Authentication results are untrusted header claims until verified as inserted by your receiving mail gateway."

    # Do not treat query-string words inside links as natural-language evidence.
    language_text = URL_RE.sub(" ", body)
    urgency = _contains(language_text, URGENCY_TERMS)
    credential = _contains(language_text, CREDENTIAL_TERMS)
    payment = _contains(language_text, PAYMENT_TERMS)
    secrecy = _contains(language_text, SECRECY_TERMS)
    oauth_words = _contains(language_text, OAUTH_TERMS)
    if urgency:
        add("urgency_pressure_language", "Message uses urgency or account-threat language: " + ", ".join(urgency[:6]) + ".", 10, "medium", "social_engineering", terms=urgency)
    if credential:
        add("credential_harvesting_language", "Message requests or discusses credentials, sign-in, MFA or identity verification: " + ", ".join(credential[:8]) + ".", 12, "medium", "social_engineering", terms=credential)
    if payment:
        add("financial_pressure_language", "Message contains payment, payroll, invoice or bank-change language: " + ", ".join(payment[:6]) + ".", 14, "medium", "social_engineering", terms=payment)
    if secrecy:
        add("secrecy_or_process_bypass", "Message discourages normal verification or asks for secrecy.", 18, "high", "social_engineering", terms=secrecy)

    # Collect links from plain text and HTML attributes; do not request them.
    candidates = URL_RE.findall(body)
    candidates.extend(html_parser.links)
    urls, seen = [], set()
    for candidate in candidates:
        candidate = candidate.rstrip(".,;:!?)\"'\u00bb")
        if candidate.lower().startswith(("http://", "https://")) and candidate not in seen:
            seen.add(candidate)
            urls.append(candidate)
        if len(urls) >= MAX_LINKS:
            break

    link_results = []
    for link in urls:
        try:
            result = analyze_url(link, enrich=enrich)
            link_results.append({"url": link, "risk_score": result["risk_score"], "risk_level": result["risk_level"], "classification": result["classification"], "hostname": result["hostname"], "evidence": result["evidence"]})
        except Exception as exc:
            link_results.append({"url": link, "analysis_error": type(exc).__name__})
    high_links = [x for x in link_results if x.get("risk_score", 0) >= 50]
    if high_links:
        add("embedded_high_risk_links", f"{len(high_links)} embedded link(s) independently triggered high-risk URL indicators.", min(35, 18 + len(high_links) * 5), "critical", "links", count=len(high_links))
    if len(urls) > 8:
        add("unusually_many_links", f"Email contains {len(urls)} distinct HTTP(S) links.", 6, "low", "links")

    oauth_links = []
    for link in urls:
        q = parse_qs(urlsplit(link).query)
        host = (urlsplit(link).hostname or "").lower()
        params = {k.lower(): values for k, values in q.items()}
        scope_values = [value.casefold() for value in params.get("scope", [])]
        scope_tokens = set()
        for value in scope_values:
            for token in value.split():
                scope_tokens.add(token.rstrip("/"))
                scope_tokens.add(token.rstrip("/").rsplit("/", 1)[-1])
        found_scopes = [scope for scope in HIGH_RISK_SCOPES if scope in scope_tokens]
        oauthish = any(k in params for k in ("client_id", "redirect_uri", "response_type", "scope")) or any(x in urlsplit(link).path.lower() for x in ("/authorize", "/oauth2", "/oauth/"))
        if oauthish:
            redirect_uri = params.get("redirect_uri", [None])[0]
            redirect_analysis = None
            if redirect_uri and redirect_uri.startswith(("http://", "https://")):
                try:
                    redirect_result = analyze_url(redirect_uri, enrich=enrich)
                    redirect_analysis = {"hostname": redirect_result["hostname"], "risk_score": redirect_result["risk_score"], "risk_level": redirect_result["risk_level"], "evidence": redirect_result["evidence"]}
                except Exception as exc:
                    redirect_analysis = {"analysis_error": type(exc).__name__}
            oauth_links.append({"url": link, "host": host, "client_id_present": "client_id" in params, "redirect_uri": redirect_uri, "redirect_uri_analysis": redirect_analysis, "scopes": params.get("scope", []), "high_privilege_scopes": found_scopes})
    if oauth_links:
        high_scopes = sorted({s for item in oauth_links for s in item["high_privilege_scopes"]})
        add("oauth_authorization_flow", "Email contains OAuth/OIDC authorization-style links. Verify application publisher, client ID, tenant, requested scopes and redirect URI independently; a legitimate identity-provider hostname does not establish app safety.", 12, "high" if high_scopes else "medium", "identity_access", high_privilege_scopes=high_scopes, oauth_link_count=len(oauth_links))
        if high_scopes:
            add("oauth_high_privilege_scope", "Authorization URL requests one or more high-impact scopes, including persistent access or broad mailbox/file permissions.", 18, "high", "identity_access", scopes=high_scopes)
        risky_redirects = [item for item in oauth_links if (item.get("redirect_uri_analysis") or {}).get("risk_score", 0) >= 50]
        if risky_redirects:
            add("oauth_redirect_uri_risk", "An OAuth redirect_uri independently triggers high-risk URL indicators. Validate the registered redirect URI in the identity provider; do not trust the email's supplied value.", 22, "high", "identity_access", count=len(risky_redirects))
        if oauth_words:
            add("oauth_consent_social_engineering", "OAuth/consent or device-code language appears alongside an authorization-style URL.", 18, "high", "identity_access", terms=oauth_words)
    elif any(term in body.casefold() for term in ("microsoft.com/devicelogin", "microsoftonline.com/devicelogin", "device code", "pair your device")):
        add("device_code_phishing_language", "Message contains device-code or device-pairing language. Verify the request through the organization's identity-provider sign-in logs and device-code policy.", 16, "medium", "identity_access")

    if attachments:
        dangerous = [a for a in attachments if a["dangerous_extension"] or a["double_extension"]]
        if dangerous:
            add("risky_attachment_types", f"{len(dangerous)} attachment(s) use executable, script, shortcut, disk-image or macro-enabled file extensions.", min(40, 22 + 5 * len(dangerous)), "critical", "attachments", filenames=[a["filename"] for a in dangerous])
        else:
            add("attachments_present", f"Email contains {len(attachments)} attachment(s); metadata and hashes were inspected without opening or executing them.", 3, "low", "attachments")

    # Linguistic indicators are explainable social-engineering cues, not an automated grammar verdict.
    if re.search(r"[\u202a-\u202e\u2066-\u2069\u200b\u200c\u200d\ufeff]", body):
        add("invisible_or_bidi_text_controls", "Body contains invisible or bidirectional Unicode control characters that can conceal or reorder displayed text.", 22, "high", "content")
    if re.search(r"(?:dear\s+(?:customer|user|account holder)|valued customer|dear\s+user)", language_text, re.I) and credential:
        add("generic_greeting_with_credential_request", "Generic greeting is combined with credential or account-verification language.", 8, "medium", "social_engineering")

    # Novel-combination/anomaly layer: transparent correlation, not a trained zero-day detector.
    correlated = len(categories)
    if correlated >= 3:
        add("cross_layer_anomaly_correlation", f"Signals span {correlated} independent analysis categories. This cross-layer combination is unusual and warrants manual review.", 12, "high", "anomaly", categories=sorted(categories))
    if {"identity", "social_engineering", "links"}.issubset(categories):
        add("identity_link_social_engineering_chain", "Sender-identity mismatch, social-engineering language and embedded links occur together.", 15, "critical", "anomaly")

    score = min(100, score)
    level = "critical" if score >= 80 else "high" if score >= 55 else "medium" if score >= 25 else "low"
    classification = "likely_phishing" if score >= 65 else "suspicious_needs_review" if score >= 25 else "no_strong_indicators"
    return {
        "analysis_type": "email",
        "subject": str(message.get("Subject", ""))[:500],
        "from": str(from_values[0])[:500] if from_values else None,
        "from_address": from_addr or None,
        "from_domain": sender_domain or None,
        "reply_to": str(reply_values[0])[:500] if reply_values else None,
        "return_path": str(return_values[0])[:500] if return_values else None,
        "date": str(message.get("Date", ""))[:200] or None,
        "message_id": str(message.get("Message-ID", ""))[:500] or None,
        "risk_score": score,
        "risk_level": level,
        "classification": classification,
        "engines": {
            "sender_identity": {"from_domain": sender_domain or None, "reply_to_domain": reply_domain or None, "return_path_domain": return_domain or None},
            "sender_domain_intelligence": sender_domain_intelligence,
            "email_authentication": {"claims": auth_claims, "interpretation": auth_note, "trusted_gateway_verified": False},
            "header_forensics": {"received_hops": len(received_headers), "received_ip_addresses": received_ips, "authentication_results_headers": len(message.get_all("Authentication-Results", [])), "message_id_present": bool(message.get("Message-ID"))},
            "url_intelligence": {"links_found": len(urls), "links_analyzed": len(link_results), "enrichment_requested": enrich, "results": link_results},
            "oauth_security": {"authorization_links": oauth_links, "note": "OAuth endpoints and scopes are triage signals; verify app registration, publisher, tenant, consent grants and redirect URI in the identity provider."},
            "attachment_analysis": {"attachments": attachments, "executed": False, "archives_extracted": False},
            "language_social_engineering": {"urgency_terms": urgency, "credential_terms": credential, "payment_terms": payment, "secrecy_terms": secrecy, "oauth_terms": oauth_words, "grammar_assessment": "Not automatically scored; linguistic cues are heuristic and require human context."},
            "unknown_threat_anomaly": {"method": "cross-layer heuristic correlation", "independent_categories": sorted(categories), "category_count": correlated, "trained_zero_day_model": False},
        },
        "evidence": evidence,
        "limitations": [
            "Email content and headers are attacker-controlled; pasted Authentication-Results are not trusted unless verified by the receiving gateway.",
            "Links are never fetched. DNS/TLS/RDAP checks occur only when the operator explicitly enables enrichment and only after public-address validation.",
            "Attachment inspection is metadata and SHA-256 only; it is not antivirus or sandbox analysis.",
            "Grammar and social-engineering cues are heuristic; legitimate emails can use urgency or authentication language.",
            "OAuth URL analysis cannot prove whether an application is malicious; inspect the tenant's app registration, publisher, consent grants and audit logs.",
            "The anomaly layer correlates known signal categories; it is not a trained zero-day detector.",
            "A low score does not prove that an email is safe.",
        ],
    }

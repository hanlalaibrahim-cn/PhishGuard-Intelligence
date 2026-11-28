from __future__ import annotations
import ipaddress, re, math
from urllib.parse import urlsplit, unquote
from dataclasses import dataclass, asdict

SHORTENERS = {"bit.ly", "t.co", "tinyurl.com", "ow.ly", "is.gd", "buff.ly", "rebrand.ly", "cutt.ly", "tiny.cc", "shorturl.at", "lnkd.in"}
SUSPICIOUS_TLDS = {"zip", "mov", "top", "xyz", "click", "work", "country", "stream", "gq", "tk", "ml", "cf"}

@dataclass
class URLFeatures:
    url_length: int
    hostname_length: int
    path_length: int
    url_depth: int
    has_ip: int
    has_at_symbol: int
    has_nonstandard_port: int
    has_https_token_in_host: int
    has_suspicious_redirect: int
    uses_shortener: int
    has_hyphen_in_host: int
    subdomain_count: int
    suspicious_tld: int
    percent_encoded_count: int
    query_parameter_count: int
    hostname_entropy: float
    has_punycode: int
    has_fragment: int

    def to_dict(self): return asdict(self)

def normalize_url(raw: str) -> str:
    if not isinstance(raw, str) or not raw.strip(): raise ValueError("URL must be a non-empty string")
    value = raw.strip()
    if len(value) > 4096: raise ValueError("URL exceeds 4096 characters")
    if any(ord(c) < 32 for c in value): raise ValueError("URL contains control characters")
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", value): value = "https://" + value
    parts = urlsplit(value)
    if parts.scheme.lower() not in {"http", "https"}: raise ValueError("Only HTTP and HTTPS URLs are supported")
    if not parts.hostname: raise ValueError("URL must contain a valid hostname")
    try: host = parts.hostname.encode("idna").decode("ascii").lower().rstrip(".")
    except UnicodeError as exc: raise ValueError("Invalid internationalized hostname") from exc
    try: port = parts.port
    except ValueError as exc: raise ValueError("Invalid port") from exc
    netloc = host + (f":{port}" if port else "")
    if parts.username or parts.password: netloc = (parts.username or "") + (":" + parts.password if parts.password else "") + "@" + netloc
    return parts._replace(scheme=parts.scheme.lower(), netloc=netloc).geturl()

def _entropy(text: str) -> float:
    if not text: return 0.0
    from collections import Counter
    n=len(text)
    return round(-sum((v/n)*math.log2(v/n) for v in Counter(text).values()), 4)

def extract_features(raw: str) -> URLFeatures:
    url = normalize_url(raw); p=urlsplit(url); host=(p.hostname or "").lower()
    try: ipaddress.ip_address(host); has_ip=1
    except ValueError: has_ip=0
    labels=[x for x in host.split('.') if x]
    try: port=p.port
    except ValueError: port=None
    tld=labels[-1] if len(labels)>1 else ""
    return URLFeatures(
        url_length=len(url), hostname_length=len(host), path_length=len(p.path),
        url_depth=len([x for x in p.path.split('/') if x]), has_ip=has_ip,
        has_at_symbol=int('@' in p.netloc), has_nonstandard_port=int(port is not None and port not in (80,443)),
        has_https_token_in_host=int('https' in host),
        has_suspicious_redirect=int('//' in p.path or 'http%3a' in p.query.lower() or 'https%3a' in p.query.lower()),
        uses_shortener=int(host in SHORTENERS), has_hyphen_in_host=int('-' in host),
        subdomain_count=max(0,len(labels)-2), suspicious_tld=int(tld in SUSPICIOUS_TLDS),
        percent_encoded_count=len(re.findall(r'%[0-9a-fA-F]{2}',url)),
        query_parameter_count=len([x for x in p.query.split('&') if x]), hostname_entropy=_entropy(host),
        has_punycode=int('xn--' in host), has_fragment=int(bool(p.fragment)))

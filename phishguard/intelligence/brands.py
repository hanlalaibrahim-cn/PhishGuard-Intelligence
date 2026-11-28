"""Brand impersonation and lookalike-domain heuristics (offline by default)."""
from __future__ import annotations
import re
from urllib.parse import urlsplit

# Curated starter set. This is not a complete or authoritative brand registry.
BRANDS = {
    "paypal": {"domains": ["paypal.com"], "name": "PayPal"},
    "microsoft": {"domains": ["microsoft.com", "microsoftonline.com", "live.com", "office.com", "outlook.com", "microsoft365.com"], "name": "Microsoft"},
    "booking": {"domains": ["booking.com"], "name": "Booking.com"},
    "google": {"domains": ["google.com", "gmail.com", "google.co.in"], "name": "Google"},
    "amazon": {"domains": ["amazon.com", "amazon.in"], "name": "Amazon"},
    "apple": {"domains": ["apple.com", "icloud.com"], "name": "Apple"},
    "netflix": {"domains": ["netflix.com"], "name": "Netflix"},
    "facebook": {"domains": ["facebook.com", "fb.com"], "name": "Facebook"},
    "instagram": {"domains": ["instagram.com"], "name": "Instagram"},
    "linkedin": {"domains": ["linkedin.com"], "name": "LinkedIn"},
    "dhl": {"domains": ["dhl.com"], "name": "DHL"},
    "dropbox": {"domains": ["dropbox.com"], "name": "Dropbox"},
    "adobe": {"domains": ["adobe.com"], "name": "Adobe"},
    "steam": {"domains": ["steampowered.com", "steamcommunity.com"], "name": "Steam"},
}

# Small suffix helper for common public suffixes; production deployments should use a maintained PSL.
MULTI_SUFFIXES = {"co.uk", "org.uk", "ac.uk", "com.au", "net.au", "co.in", "firm.in", "net.in", "org.in", "co.nz", "com.br", "com.sg"}

def registrable_domain(host: str) -> str:
    labels = host.lower().strip('.').split('.')
    if len(labels) <= 2: return '.'.join(labels)
    suffix2 = '.'.join(labels[-2:])
    return '.'.join(labels[-3:]) if suffix2 in MULTI_SUFFIXES else suffix2

CONFUSABLES = str.maketrans({'а':'a','ɑ':'a','α':'a','е':'e','ε':'e','і':'i','ι':'i','ӏ':'l','ⅼ':'l','о':'o','ο':'o','р':'p','ρ':'p','с':'c','ϲ':'c','х':'x','χ':'x','у':'y','ν':'v','м':'m','т':'t','к':'k','ԁ':'d','ɡ':'g'})

def _ascii_lookalike(label: str) -> str:
    try:
        decoded=label.encode('ascii').decode('idna') if label.startswith('xn--') else label
    except Exception:
        decoded=label
    return decoded.translate(CONFUSABLES).lower()

def _distance(a: str, b: str) -> int:
    if len(a) < len(b): a, b = b, a
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1): cur.append(min(cur[-1] + 1, prev[j] + 1, prev[j-1] + (ca != cb)))
        prev = cur
    return prev[-1]

def analyze_brand(host: str) -> dict:
    host = host.lower().strip('.'); reg = registrable_domain(host)
    labels = host.split('.'); reg_labels = reg.split('.')
    sld = reg_labels[0] if reg_labels else reg
    lookalike_sld = _ascii_lookalike(sld)
    evidence = []; recognized = None; impersonations = []
    for key, item in BRANDS.items():
        for official in item['domains']:
            if host == official or host.endswith('.' + official):
                recognized = item['name']; break
            brand_root = official.split('.')[0]
            # Brand token in a different registrable domain, including brand-login.test.
            label_parts = [part for label in labels for part in label.split('-') if part]
            token_present = key in sld or brand_root in sld or any(part in (key, brand_root) for part in label_parts)
            component_distance = min((_distance(part, brand_root) for part in label_parts if len(part) >= 4), default=99)
            sld_distance = min(_distance(sld, brand_root), _distance(lookalike_sld, brand_root))
            homoglyph = lookalike_sld != sld and sld_distance <= 2
            typo = (len(sld) >= 4 and sld_distance <= 2 and sld != brand_root) or component_distance <= 1
            if token_present or typo or homoglyph:
                reason = 'brand_token_in_unrelated_domain' if token_present else 'homoglyph_lookalike' if homoglyph else 'possible_typosquatting'
                item_e = {"brand": item['name'], "official_domains": item['domains'], "reason": reason, "registrable_domain": reg}
                if item_e not in impersonations: impersonations.append(item_e)
        if recognized: break
    if recognized:
        impersonations = []
    if recognized:
        evidence.append({"code":"official_brand_domain","brand":recognized,"detail":"Hostname matches a configured official domain."})
    for hit in impersonations:
        evidence.append({"code":hit['reason'],"brand":hit['brand'],"detail":f"{hit['brand']} is referenced by a domain that is not in the configured official-domain list."})
    return {"recognized_brand":recognized,"impersonation_suspected":bool(impersonations),"matches":impersonations,"evidence":evidence,"registry_scope":"curated starter list; not exhaustive"}

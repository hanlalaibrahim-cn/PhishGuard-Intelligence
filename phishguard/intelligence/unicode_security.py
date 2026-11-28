"""Defensive Unicode/IDN spoof checks inspired by Unicode UTS #39.

This lightweight local detector is a heuristic, not a complete UTS #39
confusables implementation. It never resolves or visits a hostname.
"""
from __future__ import annotations
import unicodedata

# Common Latin-lookalikes observed in mixed-script spoofing. Keep the original
# hostname for display/evidence; this mapping is only for comparison.
CONFUSABLES = str.maketrans({
    'а':'a','ɑ':'a','α':'a','Α':'a','А':'a','Ь':'b','в':'b','В':'b',
    'с':'c','ϲ':'c','С':'c','ԁ':'d','е':'e','ё':'e','ε':'e','Ε':'e','Е':'e',
    'ғ':'f','ɡ':'g','һ':'h','н':'h','і':'i','ι':'i','Ι':'i','ӏ':'l','ⅼ':'l',
    'м':'m','Μ':'m','ո':'n','п':'n','о':'o','Ο':'o','О':'o','ο':'o',
    'р':'p','Ρ':'p','Р':'p','ԛ':'q','г':'r','ѕ':'s','Ѕ':'s','т':'t','Τ':'t',
    'υ':'u','Ս':'u','ν':'v','ѵ':'v','ԝ':'w','х':'x','Χ':'x','Х':'x',
    'у':'y','Ү':'y','Ζ':'z','ᴢ':'z','０':'0','１':'1','Ӏ':'l'
})

def _script(ch: str) -> str | None:
    if not ch.isalpha():
        return None
    name = unicodedata.name(ch, '')
    for script in ('LATIN','CYRILLIC','GREEK','ARMENIAN','HEBREW','ARABIC','DEVANAGARI','BENGALI','TAMIL','TELUGU','THAI','HIRAGANA','KATAKANA','HANGUL','CJK'):
        if script in name:
            return script
    return 'OTHER'

def _decode_label(label: str) -> str:
    try:
        return label.encode('ascii').decode('idna') if label.lower().startswith('xn--') else label
    except (UnicodeError, UnicodeDecodeError):
        return label

def analyze_unicode_host(original_host: str, ascii_host: str, brands: dict | None = None) -> dict:
    labels = [x for x in original_host.rstrip('.').split('.') if x]
    decoded = '.'.join(_decode_label(x) for x in ascii_host.rstrip('.').split('.'))
    scripts = sorted({s for ch in decoded for s in [_script(ch)] if s})
    mixed = len(scripts) > 1
    mapped = decoded.translate(CONFUSABLES).casefold()
    suspicious_idn = any(label.lower().startswith('xn--') for label in ascii_host.split('.'))
    non_ascii = any(ord(ch) > 127 for ch in decoded)
    brand_hits = []
    for key, item in (brands or {}).items():
        if key in mapped and key not in decoded.casefold():
            brand_hits.append(item['name'])
    evidence = []
    if suspicious_idn:
        evidence.append({'code':'idn_punycode_hostname','detail':'Hostname contains an IDN/Punycode label; inspect its decoded Unicode representation.','severity':'high'})
    if mixed:
        evidence.append({'code':'mixed_script_hostname','detail':f'Hostname mixes writing systems ({", ".join(scripts)}), which can be used for visual spoofing.','severity':'high','scripts':scripts})
    if non_ascii:
        evidence.append({'code':'unicode_hostname','detail':'Hostname contains non-ASCII Unicode characters; compare the displayed form with its ASCII/Punycode form.','severity':'medium','decoded_hostname':decoded})
    if brand_hits:
        evidence.append({'code':'unicode_brand_confusable','detail':'Unicode confusable mapping resembles a protected brand token: '+', '.join(sorted(set(brand_hits)))+'.','severity':'critical','brands':sorted(set(brand_hits)),'comparison_skeleton':mapped})
    return {'original_hostname':original_host,'ascii_hostname':ascii_host,'unicode_decoded_hostname':decoded,
            'comparison_skeleton':mapped,'scripts':scripts,'mixed_script':mixed,'contains_non_ascii':non_ascii,
            'contains_punycode':suspicious_idn,'brand_confusable_matches':sorted(set(brand_hits)),
            'evidence':evidence,'method':'curated confusable map + Unicode character-name script heuristic; not a complete UTS #39 implementation'}

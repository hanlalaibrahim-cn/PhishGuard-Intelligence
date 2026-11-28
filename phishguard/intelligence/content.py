"""Offline HTML inspection. The engine never fetches submitted URLs."""
from __future__ import annotations
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit

class _Inspector(HTMLParser):
    def __init__(self, page_url: str):
        super().__init__(convert_charrefs=True); self.page_url=page_url; self.forms=[]; self.iframes=[]; self.scripts=[]; self.password_fields=0; self.hidden_fields=0
    def handle_starttag(self, tag, attrs):
        a=dict(attrs)
        if tag.lower()=='form': self.forms.append(a.get('action',''))
        elif tag.lower()=='iframe': self.iframes.append(a.get('src',''))
        elif tag.lower()=='script' and a.get('src'): self.scripts.append(a['src'])
        elif tag.lower()=='input':
            typ=(a.get('type') or 'text').lower()
            if typ=='password': self.password_fields+=1
            if typ=='hidden' or a.get('hidden') is not None: self.hidden_fields+=1

def analyze_html(html: str, page_url: str = 'https://unknown.invalid/') -> dict:
    if not isinstance(html,str): raise ValueError('HTML must be text')
    if len(html.encode('utf-8')) > 1_000_000: raise ValueError('HTML input exceeds 1 MB limit')
    p=urlsplit(page_url); base=f'{p.scheme}://{p.netloc}' if p.scheme and p.netloc else ''
    parser=_Inspector(page_url); parser.feed(html[:1_000_000])
    def external(items):
        out=[]
        for item in items:
            if not item: continue
            absolute=urljoin(page_url,item); q=urlsplit(absolute)
            if base and q.netloc and q.netloc.lower()!=p.netloc.lower(): out.append(absolute)
        return out
    ext_forms=external(parser.forms); ext_iframes=external(parser.iframes); ext_scripts=external(parser.scripts)
    evidence=[]
    if parser.password_fields: evidence.append({'code':'password_input_present','count':parser.password_fields,'severity':'review','detail':'Password input exists; legitimate sign-in pages also use password fields.'})
    if ext_forms: evidence.append({'code':'external_form_action','count':len(ext_forms),'severity':'high','detail':'Form submits to a different hostname.'})
    if ext_iframes: evidence.append({'code':'external_iframe','count':len(ext_iframes),'severity':'medium','detail':'Page embeds iframe content from another hostname.'})
    if ext_scripts: evidence.append({'code':'external_scripts','count':len(ext_scripts),'severity':'review','detail':'Page loads scripts from other hostnames.'})
    lower_html=html.lower()
    template_markers=[marker for marker in ('{{.email}}','{{.firstname}}','{{.lastname}}','{{.url}}','{{.tracker}}') if marker in lower_html]
    if template_markers: evidence.append({'code':'phishing_campaign_template_markers','count':len(template_markers),'markers':template_markers,'severity':'medium','detail':'HTML contains template placeholders commonly used by phishing-simulation/campaign tooling. This is a lead, not proof of a specific framework or malicious activity.'})
    if 'gophish' in lower_html: evidence.append({'code':'gophish_string_reference','severity':'medium','detail':'HTML contains a GoPhish string reference. Verify surrounding context; this may be documentation or a benign reference.'})
    return {'analysis_mode':'offline_html_only','password_input_count':parser.password_fields,'hidden_input_count':parser.hidden_fields,
            'form_count':len(parser.forms),'external_form_actions':ext_forms,'external_iframes':ext_iframes,'external_scripts':ext_scripts,
            'evidence':evidence,'limitations':['HTML was supplied by the caller and was not fetched or executed.','A password form alone is not proof of phishing.']}

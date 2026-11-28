from __future__ import annotations
from urllib.parse import urlsplit
from phishguard.core.features import extract_features, normalize_url
from phishguard.intelligence.brands import analyze_brand, BRANDS
from phishguard.intelligence.domain import passive_domain, enrich_domain
from phishguard.intelligence.threat import check_threat_feed
from phishguard.intelligence.ml import model_assessment
from phishguard.intelligence.infrastructure import analyze_infrastructure
from phishguard.intelligence.unicode_security import analyze_unicode_host

WEIGHTS = {
    'has_ip': 30, 'has_at_symbol': 12, 'has_nonstandard_port': 6,
    'has_https_token_in_host': 8, 'has_suspicious_redirect': 10,
    'uses_shortener': 5, 'has_hyphen_in_host': 3, 'subdomain_count': 4,
    'suspicious_tld': 7, 'has_punycode': 14, 'percent_encoded_count': 4,
}

def analyze_url(url: str, enrich: bool = False) -> dict:
    raw_value=url.strip() if isinstance(url,str) else url
    raw_with_scheme=raw_value if isinstance(raw_value,str) and '://' in raw_value else 'https://' + str(raw_value)
    try: original_host=(urlsplit(raw_with_scheme).hostname or '')
    except Exception: original_host=''
    normalized=normalize_url(url); parts=urlsplit(normalized); host=(parts.hostname or '').lower()
    f=extract_features(normalized); d=f.to_dict(); evidence=[]; score=0
    def add(code, detail, points, severity='medium', **extra):
        nonlocal score
        score += points
        evidence.append({'code':code,'detail':detail,'points':points,'severity':severity,**extra})
    for key, weight in WEIGHTS.items():
        value=d[key]; active=value>(2 if key=='subdomain_count' else 0)
        if active: add(key, f'{key.replace("_"," ")} indicator is present (value: {value}).', weight, 'high' if weight>=10 else 'medium', value=value)
    if f.url_length>100: add('long_url','URL is unusually long.',4,'low',value=f.url_length)
    if f.hostname_entropy>3.7: add('high_hostname_entropy','Hostname has relatively high character entropy.',4,'low',value=f.hostname_entropy)
    if parts.scheme=='http': add('unencrypted_http','URL uses HTTP rather than HTTPS.',5,'medium')
    if any(x in (parts.path+'?'+parts.query).lower() for x in ('login','signin','verify','account','password','secure','update','payment')):
        add('credential_or_account_path','Path or query contains account, credential or verification language.',10,'medium')
    brand=analyze_brand(host)
    host_terms={'secure','login','signin','verify','verification','account','update','payment','billing','wallet','password','auth','support'}
    if not brand['recognized_brand'] and any(part in host_terms for label in host.split('.') for part in label.split('-')):
        add('deceptive_hosting_language','Unverified hostname uses security, account or credential-themed language. This is a contextual signal, not proof of phishing.',8,'medium')
    for item in brand['matches']:
        add(item['reason'],f"Possible {item['brand']} impersonation: the hostname references the brand but is not a configured official domain.",55,'critical',brand=item['brand'],registrable_domain=item['registrable_domain'])
    unicode_result=analyze_unicode_host(original_host or host,host,BRANDS)
    for item in unicode_result['evidence']:
        points=58 if item['code']=='unicode_brand_confusable' else 24 if item['code']=='mixed_script_hostname' else 15 if item['code']=='idn_punycode_hostname' else 8
        add(item['code'],item['detail'],points,'critical' if points>=50 else 'high' if points>=20 else 'medium',**{k:v for k,v in item.items() if k not in {'code','detail','severity'}})
    infrastructure=analyze_infrastructure(normalized,host)
    for item in infrastructure['evidence']:
        add(item['code'],item['detail'],item['points'],item['severity'],**{k:v for k,v in item.items() if k not in {'code','detail','points','severity'}})
    domain=enrich_domain(host) if enrich else passive_domain(host)
    if domain['is_reserved_test_domain']:
        add('reserved_test_domain','Hostname uses a reserved example/test namespace or a non-global/reserved IP; this is not a live reputation verdict.',2,'info')
    threat=check_threat_feed(normalized,host)
    if threat['matched']: add('local_threat_feed_match','Hostname matched an operator-provided local threat feed.',70,'critical')
    ml=model_assessment(d)
    # ML contributes only when a compatible, locally trained model exists; it cannot overrule evidence.
    if ml['available'] and ml['probability'] is not None:
        add('ml_model_signal',f"Local model probability for phishing: {ml['probability']:.1%}.",round(ml['probability']*12),'medium',probability=ml['probability'],model=ml['model_name'])
    score=min(100,score)
    # Strong, independent spoofing evidence must not be diluted by weak benign-looking URL features.
    strong_spoof=any(x['code'] in {'unicode_brand_confusable','brand_token_in_unrelated_domain','homoglyph_lookalike','possible_typosquatting'} for x in evidence)
    if strong_spoof: score=max(score,65)
    if infrastructure['local_or_private_target'] and any(x['code']=='credential_or_account_path' for x in evidence): score=max(score,55)
    level='critical' if score>=80 else 'high' if score>=50 else 'medium' if score>=25 else 'low'
    classification='likely_phishing' if score>=60 else 'suspicious_needs_review' if score>=25 else 'no_strong_indicators'
    if brand['recognized_brand'] and not brand['impersonation_suspected'] and not threat['matched']:
        evidence.append({'code':'recognized_official_domain','detail':f"Hostname matches configured official domain(s) for {brand['recognized_brand']}; this is not a guarantee that the URL or page is safe.",'points':0,'severity':'info'})
    return {
      'submitted_url':url,'normalized_url':normalized,'hostname':host,'classification':classification,'risk_score':score,'risk_level':level,
      'engine':'phishguard_multi_engine_v3','engines':{
        'brand_intelligence':brand,'unicode_security':unicode_result,'infrastructure_intelligence':infrastructure,'domain_intelligence':domain,'web_content':{'available':False,'mode':'offline_html_endpoint','detail':'Submit caller-provided HTML to /api/analyze/html; no URL is fetched.'},
        'threat_intelligence':threat,'ml_intelligence':ml,'heuristics':{'features':d}},
      'features':d,'evidence':evidence,
      'limitations':['Risk score is a triage score, not a calibrated probability of phishing.','Brand coverage is a curated starter list and is not exhaustive.','DNS/RDAP/TLS enrichment is opt-in and may be unavailable.','HTML inspection is offline and requires caller-supplied HTML.','Threat-feed results depend on the freshness and provenance of the local feed.','A low score does not prove a website is legitimate.','Unicode analysis uses a curated confusable map and is not a complete UTS #39 implementation.','Tunnel and phishing-tool indicators are dual-use and require corroborating evidence.']
    }

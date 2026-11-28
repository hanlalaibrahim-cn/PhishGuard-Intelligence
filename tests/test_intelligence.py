from fastapi.testclient import TestClient
from phishguard.api.main import app
from phishguard.core.scoring import analyze_url
from phishguard.intelligence.content import analyze_html
from phishguard.intelligence.brands import analyze_brand

client=TestClient(app)

def test_paypal_brand_impersonation_is_high_risk():
    result=analyze_url('http://paypal-secure-login.test/verify')
    assert result['risk_level'] in {'high','critical'}
    assert result['engines']['brand_intelligence']['impersonation_suspected']

def test_microsoft_brand_impersonation_is_detected():
    result=analyze_url('http://microsoft-security-alert.test/update')
    assert result['engines']['brand_intelligence']['impersonation_suspected']
    assert any(x['code']=='brand_token_in_unrelated_domain' for x in result['evidence'])

def test_booking_official_domain_recognized():
    result=analyze_url('https://www.booking.com')
    assert result['engines']['brand_intelligence']['recognized_brand']=='Booking.com'
    assert not result['engines']['brand_intelligence']['impersonation_suspected']

def test_booking_domain_in_subdomain_is_impersonation():
    result=analyze_url('https://booking.com.fake-domain.test/login')
    assert result['engines']['brand_intelligence']['impersonation_suspected']

def test_homoglyph_punycode_signal():
    result=analyze_brand('xn--pple-43d.com')
    assert result['impersonation_suspected']

def test_html_offline_inspection_finds_external_form():
    html='<form action="https://collect.evil.test/login"><input type="password"></form><iframe src="https://other.test"></iframe>'
    result=analyze_html(html,'https://brand.example/login')
    codes={x['code'] for x in result['evidence']}
    assert 'external_form_action' in codes and 'password_input_present' in codes
    assert result['analysis_mode']=='offline_html_only'

def test_html_endpoint():
    response=client.post('/api/analyze/html',json={'html':'<input type="password">','page_url':'https://example.test/login'})
    assert response.status_code==200 and response.json()['password_input_count']==1

def test_optional_enrichment_off_by_default():
    result=analyze_url('https://example.com')
    assert result['engines']['domain_intelligence']['enrichment_performed'] is False

def test_local_threat_feed_is_empty_by_default():
    result=analyze_url('https://booking.com')
    assert result['engines']['threat_intelligence']['matched'] is False


def test_ip_hosted_login_is_high_risk():
    result=analyze_url('http://192.0.2.10/login')
    assert result['risk_level'] in {'high','critical'}
    assert any(x['code']=='has_ip' for x in result['evidence'])

def test_non_global_ip_enrichment_is_blocked_without_network():
    from phishguard.intelligence.domain import enrich_domain
    result=enrich_domain('127.0.0.1')
    assert result['enrichment_performed'] is False
    assert any('blocked' in note for note in result['notes'])

def test_ml_engine_reports_missing_model_without_fabricating_prediction():
    from phishguard.intelligence.ml import model_assessment
    from phishguard.core.features import extract_features
    result=model_assessment(extract_features('https://example.com').to_dict(), model_path=__import__('pathlib').Path('/definitely/missing/model.joblib'))
    assert result['available'] is False and result['prediction'] is None

def test_unicode_mixed_script_paypal_spoof_is_high_risk():
    # Cyrillic small a (U+0430) replaces Latin a.
    result=analyze_url('https://pаypal.example/login')
    assert result['risk_level'] in {'high','critical'}
    assert any(x['code']=='unicode_brand_confusable' for x in result['evidence'])
    assert result['engines']['unicode_security']['mixed_script'] is True

def test_ascii_character_swap_brand_spoof_is_high_risk():
    result=analyze_url('https://paypa1-secure-login.test/verify')
    assert result['risk_level'] in {'high','critical'}
    assert result['engines']['brand_intelligence']['impersonation_suspected']

def test_localhost_credential_target_is_high_risk():
    result=analyze_url('http://127.0.0.1/login')
    assert result['risk_level'] in {'high','critical'}
    assert result['engines']['infrastructure_intelligence']['local_or_private_target']

def test_cloudflare_tunnel_is_contextual_not_automatically_phishing():
    result=analyze_url('https://sample.trycloudflare.com/')
    infra=result['engines']['infrastructure_intelligence']
    assert infra['tunnel_infrastructure'] is True
    assert result['risk_score'] < 50

def test_cloudflare_tunnel_with_brand_and_login_is_high_risk():
    result=analyze_url('https://paypal-login.trycloudflare.com/signin')
    assert result['risk_level'] in {'high','critical'}

def test_official_booking_domain_not_flagged_by_unicode_or_infra():
    result=analyze_url('https://www.booking.com/')
    assert result['risk_level']=='low'
    assert not result['engines']['unicode_security']['evidence']
    assert not result['engines']['infrastructure_intelligence']['evidence']

def test_html_campaign_template_marker_is_reported():
    result=analyze_html('<form><input type="password"></form><p>{{.Email}} {{.URL}}</p>','https://example.test/login')
    assert any(x['code']=='phishing_campaign_template_markers' for x in result['evidence'])


def test_official_amazon_in_domain_not_flagged():
    result=analyze_url('https://www.amazon.in/')
    assert result['engines']['brand_intelligence']['recognized_brand']=='Amazon'
    assert not result['engines']['brand_intelligence']['impersonation_suspected']
    assert result['risk_level']=='low'

def test_generic_secure_login_domain_is_at_least_medium():
    result=analyze_url('http://secure-login.example.test/account/verify')
    assert result['risk_level'] in {'medium','high','critical'}

def test_punycode_hostname_is_decoded_for_inspection():
    result=analyze_url('https://xn--pple-43d.com/login')
    assert result['engines']['unicode_security']['contains_punycode']
    assert result['risk_level'] in {'medium','high','critical'}

def test_api_returns_unicode_and_infrastructure_layers():
    response=client.post('/api/analyze',json={'url':'https://sample.trycloudflare.com/'})
    data=response.json()
    assert response.status_code==200
    assert 'unicode_security' in data['engines']
    assert 'infrastructure_intelligence' in data['engines']

def test_gophish_html_string_marker_is_reported_as_context_only():
    result=analyze_html('<html><body><!-- GoPhish training template --><form><input type="password"></form></body></html>','https://lab.example/login')
    assert any(x['code']=='gophish_string_reference' for x in result['evidence'])

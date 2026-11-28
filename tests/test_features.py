import pytest
from phishguard.core.features import normalize_url,extract_features
from phishguard.core.scoring import analyze_url

def test_adds_scheme_and_normalizes_host():
 assert normalize_url('Example.COM/path')=='https://example.com/path'
def test_detects_ip_and_at_symbol():
 f=extract_features('http://192.0.2.10/login')
 assert f.has_ip==1
 f2=extract_features('https://trusted.example@evil.test/login')
 assert f2.has_at_symbol==1
def test_punycode_detection():
 assert extract_features('https://xn--pple-43d.com').has_punycode==1
def test_rejects_unsupported_scheme():
 with pytest.raises(ValueError): normalize_url('javascript:alert(1)')
def test_rejects_empty_and_oversized():
 with pytest.raises(ValueError): normalize_url(' ')
 with pytest.raises(ValueError): normalize_url('a'*5000)
def test_scoring_explains_signals():
 r=analyze_url('http://192.0.2.1/a@b?next=https%3A%2F%2Fevil.test')
 assert r['risk_score']>0 and r['evidence']
 assert r['limitations']

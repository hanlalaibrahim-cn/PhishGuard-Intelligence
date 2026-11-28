from fastapi.testclient import TestClient
from phishguard.api.main import app

client=TestClient(app)
def test_health_and_dashboard():
 assert client.get('/api/health').status_code==200
 assert 'PhishGuard' in client.get('/').text
def test_analyze_endpoint():
 r=client.post('/api/analyze',json={'url':'example.com'})
 assert r.status_code==200 and 'risk_score' in r.json()
def test_invalid_scheme_rejected():
 assert client.post('/api/analyze',json={'url':'javascript:alert(1)'}).status_code==422
def test_batch_limit_and_result():
 r=client.post('/api/analyze/batch',json={'urls':['example.com','https://xn--pple-43d.com']})
 assert r.status_code==200 and r.json()['total']==2


def test_local_api_sets_browser_security_headers():
    response = client.get('/api/health')
    assert response.status_code == 200
    assert response.headers['x-content-type-options'] == 'nosniff'
    assert response.headers['x-frame-options'] == 'DENY'
    assert "frame-ancestors 'none'" in response.headers['content-security-policy']
    assert response.headers['cache-control'] == 'no-store'


def test_local_api_rejects_untrusted_host():
    response = client.get('/api/health', headers={'host': 'attacker.example'})
    assert response.status_code == 403


def test_local_api_rejects_untrusted_browser_origin():
    response = client.post('/api/analyze/email', headers={'origin': 'https://attacker.example'}, json={'raw_email': 'Hello'})
    assert response.status_code == 403


def test_api_docs_are_disabled_by_default():
    assert client.get('/docs').status_code == 404
    assert client.get('/openapi.json').status_code == 404


def test_security_headers_are_present_on_rejected_requests():
    response = client.get('/api/health', headers={'host': 'attacker.example'})
    assert response.status_code == 403
    assert response.headers['x-content-type-options'] == 'nosniff'
    assert response.headers['cache-control'] == 'no-store'


def test_html_error_message_uses_correct_endpoint_context(monkeypatch):
    import phishguard.api.main as api_module
    def fail(*args, **kwargs):
        raise RuntimeError('internal detail must not be exposed')
    monkeypatch.setattr(api_module, 'analyze_html', fail)
    response = client.post('/api/analyze/html', json={'html': '<p>hello</p>'})
    assert response.status_code == 500
    assert response.json()['detail'].startswith('HTML inspection failed safely:')
    assert 'internal detail' not in response.text

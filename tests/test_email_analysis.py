from fastapi.testclient import TestClient
from phishguard.api.main import app
from phishguard.intelligence.email_analysis import analyze_email

client = TestClient(app)


def test_email_api_accepts_pasted_body():
    response = client.post('/api/analyze/email', json={'raw_email': 'Hello, please review this message.'})
    assert response.status_code == 200
    assert response.json()['analysis_type'] == 'email'
    assert 'unknown_threat_anomaly' in response.json()['engines']


def test_reply_to_mismatch_and_urgency_raise_findings():
    raw = '''From: Microsoft Security <alerts@unrelated-example.test>\nReply-To: collect@other-example.test\nSubject: Urgent verify your account\nMessage-ID: <abc@example.test>\n\nDear customer, your account is suspended. Verify your password immediately: http://microsoft-security-alert.test/login'''
    result = analyze_email(raw)
    codes = {item['code'] for item in result['evidence']}
    assert 'reply_to_domain_mismatch' in codes
    assert 'urgency_pressure_language' in codes
    assert 'embedded_high_risk_links' in codes or result['engines']['url_intelligence']['links_found'] == 1
    assert result['risk_score'] >= 25


def test_oauth_consent_and_high_privilege_scope_detected():
    raw = '''From: Identity Team <noreply@unrelated.test>\nSubject: Approve access\n\nPlease grant access and authorize this application: https://login.microsoftonline.com/common/oauth2/v2.0/authorize?client_id=abc&response_type=code&redirect_uri=https%3A%2F%2Fevil.test%2Fcb&scope=offline_access%20Mail.ReadWrite'''
    result = analyze_email(raw)
    oauth = result['engines']['oauth_security']['authorization_links']
    assert oauth
    assert 'offline_access' in oauth[0]['high_privilege_scopes']
    assert any(x['code'] == 'oauth_consent_social_engineering' for x in result['evidence'])


def test_authentication_headers_are_not_trusted():
    result = analyze_email('Authentication-Results: mx.example; spf=fail; dkim=pass; dmarc=fail\n\nHello')
    auth = result['engines']['email_authentication']
    assert auth['claims']['spf'] == 'fail'
    assert auth['trusted_gateway_verified'] is False


def test_body_only_and_empty_input():
    assert analyze_email('Hello there')['risk_score'] == 0
    try:
        analyze_email('  ')
        assert False, 'expected ValueError'
    except ValueError:
        pass


def test_eml_attachment_is_hashed_not_executed():
    raw = '''From: sender@example.test\nSubject: attachment\nMIME-Version: 1.0\nContent-Type: multipart/mixed; boundary="x"\n\n--x\nContent-Type: text/plain\n\nPlease open attached file.\n--x\nContent-Type: application/octet-stream\nContent-Disposition: attachment; filename="invoice.pdf.exe"\nContent-Transfer-Encoding: base64\n\nSGVsbG8=\n--x--'''
    result = analyze_email(raw)
    item = result['engines']['attachment_analysis']['attachments'][0]
    assert item['dangerous_extension'] is True
    assert item['double_extension'] is True
    assert len(item['sha256']) == 64
    assert result['engines']['attachment_analysis']['executed'] is False


def test_email_file_endpoint_rejects_oversize_input():
    response = client.post('/api/analyze/email', json={'raw_email': 'x' * 2_000_001})
    assert response.status_code == 422


def test_email_html_anchor_urls_are_extracted():
    raw = '''From: alerts@sender.test\nSubject: review\nContent-Type: text/html\n\n<html><a href="http://paypal-secure-login.test/verify">Review</a></html>'''
    result = analyze_email(raw)
    assert result['engines']['url_intelligence']['links_found'] == 1
    assert result['engines']['url_intelligence']['results'][0]['hostname'] == 'paypal-secure-login.test'


def test_official_brand_sender_display_name_is_not_flagged():
    result = analyze_email('From: PayPal Support <service@paypal.com>\nSubject: Receipt\n\nYour receipt is available.')
    codes = {item['code'] for item in result['evidence']}
    assert 'display_name_brand_mismatch' not in codes


def test_oauth_redirect_uri_is_independently_analysed():
    raw = '''From: Security <notify@random-sender.test>\nSubject: Grant access\n\nPlease authorize this application: https://login.microsoftonline.com/common/oauth2/v2.0/authorize?client_id=abc&response_type=code&redirect_uri=http%3A%2F%2Fpaypal-secure-login.test%2Fcallback&scope=offline_access'''
    result = analyze_email(raw)
    oauth = result['engines']['oauth_security']['authorization_links'][0]
    assert oauth['redirect_uri_analysis']['risk_score'] >= 50
    assert any(x['code'] == 'oauth_redirect_uri_risk' for x in result['evidence'])


def test_microsoft_identity_domain_is_recognized_without_display_name_false_positive():
    result = analyze_email(
        'From: Microsoft Identity <noreply@microsoftonline.com>\n'
        'Subject: Sign-in notice\n\nYour organization uses Microsoft identity services.'
    )
    codes = {item['code'] for item in result['evidence']}
    assert 'display_name_brand_mismatch' not in codes
    assert result['risk_score'] == 0


def test_oauth_url_query_words_are_not_misread_as_email_body_language():
    raw = (
        'From: Identity Team <noreply@contoso.example>\n'
        'Subject: OAuth link\nContent-Type: text/html\n\n'
        '<html><body><p>Review the connected application details.</p>'
        '<a href="https://login.microsoftonline.com/common/oauth2/v2.0/authorize?'
        'client_id=abc&response_type=code&redirect_uri=https%3A%2F%2Fapp.example%2Fcallback&'
        'scope=openid%20profile">Continue</a></body></html>'
    )
    result = analyze_email(raw)
    codes = {item['code'] for item in result['evidence']}
    assert 'credential_harvesting_language' not in codes
    assert 'oauth_authorization_flow' in codes
    assert result['engines']['url_intelligence']['links_found'] == 1


def test_mime_part_count_is_bounded():
    parts = ['From: sender@example.test', 'Subject: multipart limit', 'MIME-Version: 1.0',
             'Content-Type: multipart/mixed; boundary="pg-boundary"', '']
    for index in range(260):
        parts.extend(['--pg-boundary', 'Content-Type: text/plain; charset=utf-8', '', f'Part {index}'])
    parts.append('--pg-boundary--')
    try:
        analyze_email('\n'.join(parts))
        assert False, 'expected MIME part limit to reject the message'
    except ValueError as exc:
        assert 'MIME parts' in str(exc)


def test_oauth_high_privilege_scope_is_not_double_counted():
    raw = (
        'From: Identity Team <noreply@sender.example>\nSubject: Access\n\n'
        'https://login.microsoftonline.com/common/oauth2/v2.0/authorize?'
        'client_id=abc&response_type=code&scope=offline_access%20Mail.ReadWrite'
    )
    result = analyze_email(raw)
    points = {item['code']: item['points'] for item in result['evidence']}
    assert points['oauth_authorization_flow'] == 12
    assert points['oauth_high_privilege_scope'] == 18

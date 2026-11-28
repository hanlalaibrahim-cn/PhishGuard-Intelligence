from phishguard.core.scoring import analyze_url
from phishguard.reports.export import export_html,export_json

def test_report_exports(tmp_path):
 data=analyze_url('example.com'); j=export_json(data,tmp_path/'r.json'); h=export_html(data,tmp_path/'r.html')
 assert j.exists() and h.exists() and 'PhishGuard' in h.read_text()

def test_html_report_escapes_untrusted_url(tmp_path):
 data=analyze_url('example.com/<script>alert(1)</script>')
 report=export_html(data,tmp_path/'safe.html').read_text()
 assert '<script>alert(1)</script>' not in report
 assert '&lt;script&gt;' in report

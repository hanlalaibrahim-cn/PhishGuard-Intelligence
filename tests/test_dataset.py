import csv,json
from phishguard.dataset.pipeline import generate_dataset

def test_generate_deduplicated_labeled_dataset(tmp_path):
 a=tmp_path/'benign.csv'; b=tmp_path/'phish.csv'; out=tmp_path/'out.csv'
 a.write_text('url\nexample.com\nexample.com\n',encoding='utf8')
 b.write_text('url\nlogin-verify.test\n',encoding='utf8')
 meta=generate_dataset([('benign',a),('phishing',b)],out)
 rows=list(csv.DictReader(out.open()))
 assert len(rows)==2 and meta['counts']['benign']==1 and meta['counts']['phishing']==1
 assert out.with_suffix('.metadata.json').exists()

def test_headerless_url_list_keeps_first_record(tmp_path):
 source=tmp_path/'urls.csv'; out=tmp_path/'out.csv'
 source.write_text('first.example\nsecond.example\n',encoding='utf8')
 phish=tmp_path/'phish.csv'; phish.write_text('url\nphish.example\n',encoding='utf8')
 meta=generate_dataset([('benign',source),('phishing',phish)],out)
 assert meta['counts']['benign']==2

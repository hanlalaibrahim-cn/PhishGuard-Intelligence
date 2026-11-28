import csv, json, html as html_lib
from pathlib import Path

def export_json(result:dict,path:Path): path.write_text(json.dumps(result,indent=2),encoding='utf-8'); return path

def export_csv(results:list[dict],path:Path):
    path.parent.mkdir(parents=True,exist_ok=True)
    fields=['submitted_url','normalized_url','classification','risk_score','risk_level','engine']
    with path.open('w',newline='',encoding='utf-8') as f:
        w=csv.DictWriter(f,fieldnames=fields); w.writeheader(); w.writerows([{k:r.get(k) for k in fields} for r in results])
    return path

def export_html(result:dict,path:Path):
    path.parent.mkdir(parents=True,exist_ok=True)
    evidence_items=[]
    for item in result.get('evidence', []):
        name=html_lib.escape(str(item.get('code', item.get('feature', 'indicator'))))
        detail=html_lib.escape(str(item.get('detail', item.get('value', ''))))
        points=html_lib.escape(str(item.get('points', item.get('weight', 0))))
        evidence_items.append(f'<li><b>{name}</b>: {detail} ({points} points)</li>')
    evidence=''.join(evidence_items) or '<li>No indicators triggered.</li>'
    document=f'''<!doctype html><html><head><meta charset="utf-8"><title>PhishGuard Report</title><style>body{{font:16px system-ui;max-width:850px;margin:40px auto;padding:0 20px;color:#172033}}.score{{font-size:42px;font-weight:800}}li{{margin:8px 0}}code{{overflow-wrap:anywhere}}</style></head><body><h1>PhishGuard Intelligence</h1><p>URL: <code>{html_lib.escape(str(result['normalized_url']))}</code></p><div class="score">{result['risk_score']}/100</div><h2>{html_lib.escape(str(result['classification']))}</h2><h3>Evidence</h3><ul>{evidence}</ul><h3>Limitations</h3><ul>{''.join('<li>'+html_lib.escape(str(x))+'</li>' for x in result.get('limitations',[]))}</ul><p><small>Heuristic analysis only. Not a definitive safety verdict.</small></p></body></html>'''
    path.write_text(document,encoding='utf-8'); return path

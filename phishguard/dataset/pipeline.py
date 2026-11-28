from __future__ import annotations
import csv, hashlib, json
from pathlib import Path
from datetime import datetime, timezone
from phishguard.core.features import extract_features, normalize_url


def _read_urls(path: Path, url_column: str | None):
    """Read URL columns from headered CSVs and single-column headerless URL lists."""
    with path.open(newline='', encoding='utf-8-sig', errors='replace') as stream:
        reader = csv.reader(stream)
        first = next(reader, None)
        if not first:
            return
        known_headers = {'url', 'urls', 'domain', 'website', 'uri', 'link'}
        lowered = [cell.strip().lower() for cell in first]
        if url_column:
            try:
                index = first.index(url_column)
            except ValueError:
                raise ValueError(f"URL column '{url_column}' not found in {path.name}")
            for row in reader:
                if index < len(row) and row[index].strip():
                    yield row[index].strip()
        elif any(cell in known_headers for cell in lowered):
            index = next(i for i, cell in enumerate(lowered) if cell in known_headers)
            for row in reader:
                if index < len(row) and row[index].strip():
                    yield row[index].strip()
        else:
            # The inherited benign URL list has no header; retain its first row.
            if first[0].strip():
                yield first[0].strip()
            for row in reader:
                if row and row[0].strip():
                    yield row[0].strip()

def generate_dataset(inputs: list[tuple[str,Path]], output: Path, url_column: str|None=None):
    """Build feature rows from explicitly supplied local CSVs; label is source-declared."""
    output.parent.mkdir(parents=True,exist_ok=True); seen={}; rows=[]; rejected=[]; label_conflicts=[]; duplicate_feature_rows=0
    for label,path in inputs:
        if label not in {'phishing','benign'}: raise ValueError('Labels must be phishing or benign')
        for raw in _read_urls(Path(path),url_column):
            try:
                features=extract_features(raw); normalized=normalize_url(raw)
                digest=hashlib.sha256(normalized.encode()).hexdigest()
                label_value=1 if label=='phishing' else 0
                if digest in seen:
                    if seen[digest] != label_value: label_conflicts.append({'url':normalized,'existing_label':seen[digest],'conflicting_label':label_value,'source_file':Path(path).name})
                    continue
                seen[digest]=label_value; rows.append({'url':normalized,**features.to_dict(),'label':label_value,'source_file':Path(path).name,'url_sha256':digest})
            except Exception as exc: rejected.append({'url':raw[:300],'reason':str(exc)})
    if not rows: raise ValueError('No valid URLs were found in the supplied files')
    fields=list(rows[0]);
    with output.open('w',newline='',encoding='utf-8') as out_file:
        w=csv.DictWriter(out_file,fieldnames=fields); w.writeheader(); w.writerows(rows)
    from collections import Counter
    feature_signatures=Counter(tuple(r[k] for k in features.to_dict().keys()) for r in rows)
    duplicate_feature_rows=sum(n-1 for n in feature_signatures.values() if n>1)
    counts={'total':len(rows),'phishing':sum(r['label']==1 for r in rows),'benign':sum(r['label']==0 for r in rows),'rejected':len(rejected),'conflicting_labels':len(label_conflicts),'duplicate_feature_rows':duplicate_feature_rows}
    metadata={'generated_at':datetime.now(timezone.utc).isoformat(),'counts':counts,'sources':[str(p) for _,p in inputs], 'label_policy':'Labels inherited from caller-declared source class; source quality is not independently verified.'}
    output.with_suffix('.metadata.json').write_text(json.dumps(metadata,indent=2),encoding='utf-8')
    output.with_suffix('.rejected.json').write_text(json.dumps(rejected,indent=2),encoding='utf-8')
    output.with_suffix('.label-conflicts.json').write_text(json.dumps(label_conflicts,indent=2),encoding='utf-8')
    return metadata

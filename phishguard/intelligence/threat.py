"""Local threat-feed correlation. No remote feed is fetched during scans."""
from __future__ import annotations
import hashlib, json, os
from pathlib import Path

DEFAULT_FEED = Path(__file__).resolve().parents[2] / 'data' / 'threat_feeds' / 'domains.txt'

def check_threat_feed(url: str, hostname: str) -> dict:
    path=Path(os.getenv('PHISHGUARD_THREAT_FEED',str(DEFAULT_FEED)))
    entries=set()
    if path.exists():
        for line in path.read_text(encoding='utf-8',errors='replace').splitlines():
            line=line.strip().lower()
            if line and not line.startswith('#'): entries.add(line.split('/')[0].split(':')[0])
    match=hostname.lower() in entries or any(hostname.lower().endswith('.'+x) for x in entries)
    digest=hashlib.sha256('\n'.join(sorted(entries)).encode()).hexdigest()
    return {'matched':match,'matched_indicator':hostname if match else None,'feed_type':'local_domain_list','feed_path':str(path.name),'entries_loaded':len(entries),'feed_sha256':digest,
            'evidence':[{'code':'threat_feed_match','severity':'critical','detail':'Hostname matched a locally supplied threat-feed entry.'}] if match else [],
            'limitations':['No external threat feed is queried automatically. Feed freshness and provenance depend on the operator.']}

"""Explicitly download the allowlisted OpenPhish community feed into the local domain list.

This command is never called by the scan API. Run it manually and review the resulting
metadata before relying on indicators. The URL is fixed; arbitrary feed URLs are not accepted.
"""
from __future__ import annotations
import argparse, ipaddress, json, socket, urllib.request, urllib.error
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

SOURCES = {
    'openphish-community': 'https://openphish.com/feed.txt',
}
OUT = Path(__file__).resolve().parents[1] / 'data' / 'threat_feeds' / 'domains.txt'
META = OUT.with_suffix('.metadata.json')

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

def main():
    parser=argparse.ArgumentParser(description='Manually update PhishGuard local phishing domain indicators.')
    parser.add_argument('--source',choices=sorted(SOURCES),default='openphish-community')
    parser.add_argument('--max-bytes',type=int,default=5_000_000)
    args=parser.parse_args()
    source=SOURCES[args.source]
    req=urllib.request.Request(source,headers={'User-Agent':'PhishGuard-Intelligence/1.2','Accept':'text/plain'})
    opener=urllib.request.build_opener(NoRedirect())
    with opener.open(req,timeout=15) as response:
        if response.status!=200: raise SystemExit(f'Feed request failed: HTTP {response.status}')
        raw=response.read(args.max_bytes+1)
    if len(raw)>args.max_bytes: raise SystemExit('Feed exceeded configured size limit.')
    text=raw.decode('utf-8','replace'); domains=set(); rejected=0
    for line in text.splitlines():
        value=line.strip()
        if not value or value.startswith('#'): continue
        try:
            parsed=urlsplit(value if '://' in value else 'https://'+value)
            host=(parsed.hostname or '').encode('idna').decode('ascii').lower().rstrip('.')
            if not host: rejected+=1; continue
            # Do not import private, loopback, link-local, reserved or non-global IP literals.
            try:
                ip=ipaddress.ip_address(host)
                if not ip.is_global: rejected+=1; continue
            except ValueError: pass
            if '.' not in host or len(host)>253: rejected+=1; continue
            domains.add(host)
        except Exception: rejected+=1
    if not domains: raise SystemExit('No valid domain indicators parsed; existing feed was not changed.')
    OUT.parent.mkdir(parents=True,exist_ok=True)
    OUT.write_text('# Source: '+args.source+'\n# Retrieved: '+datetime.now(timezone.utc).isoformat()+'\n'+'\n'.join(sorted(domains))+'\n',encoding='utf-8')
    META.write_text(json.dumps({'source_name':args.source,'source_url':source,'retrieved_at':datetime.now(timezone.utc).isoformat(),'indicators':len(domains),'rejected_lines':rejected,'raw_bytes':len(raw),'note':'Review source terms, provenance and freshness before operational use.'},indent=2),encoding='utf-8')
    print(json.dumps({'updated_file':str(OUT),'indicators':len(domains),'rejected_lines':rejected},indent=2))

if __name__=='__main__': main()

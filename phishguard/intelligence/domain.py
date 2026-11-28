"""Domain intelligence. Passive by default; opt-in enrichment is restricted to public IPs."""
from __future__ import annotations
import ipaddress, json, socket, ssl, urllib.request, urllib.error
from datetime import datetime, timezone
from phishguard.intelligence.brands import registrable_domain

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl): return None

def _public_addresses(host: str) -> list[str]:
    infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    addresses = sorted({x[4][0] for x in infos})
    for address in addresses:
        ip = ipaddress.ip_address(address)
        if not ip.is_global: raise ValueError('Domain resolves to a non-public, reserved or private IP; enrichment blocked.')
    return addresses

def passive_domain(host: str) -> dict:
    ip_host = False
    try: ipaddress.ip_address(host); ip_host = True
    except ValueError: pass
    non_global_ip = ip_host and not ipaddress.ip_address(host).is_global
    return {"hostname":host,"registrable_domain":host if ip_host else registrable_domain(host),"is_ip_address":ip_host,
            "is_reserved_test_domain":host.endswith('.test') or host.endswith('.example') or host in {'example.com','example.net','example.org'} or non_global_ip,
            "enrichment_performed":False,"dns":None,"tls":None,"rdap":None,
            "notes":["Domain age, DNS, TLS and registration status are unknown until optional enrichment is explicitly requested."] + (["IP literal is non-global/reserved; outbound enrichment is blocked."] if non_global_ip else [])}

def enrich_domain(host: str) -> dict:
    """Opt-in DNS/TLS/RDAP lookup. Never connects to private/reserved destination addresses."""
    result = passive_domain(host)
    try:
        ipaddress.ip_address(host)
        result['notes'].append('RDAP/DNS/TLS enrichment skipped for IP literal.')
        return result
    except ValueError:
        pass
    try:
        addresses = _public_addresses(host)  # validates all answers before connecting
    except Exception as exc:
        result['dns'] = {"status":"blocked_or_unavailable","error":type(exc).__name__}
        result['notes'].append('No connection was made because DNS resolution failed or returned a non-public address.')
        result['enrichment_performed'] = True
        return result
    result['dns'] = {"status":"available","addresses":addresses,"mx":[],"nameservers":[],"txt":[]}
    try:
        import dns.resolver  # optional dependency declared in requirements
        resolver=dns.resolver.Resolver(); resolver.timeout=2; resolver.lifetime=3
        for record in ('MX','NS','TXT'):
            try:
                answers=resolver.resolve(host,record)
                result['dns'][record.lower()]=[str(x).strip('"') for x in answers][:20]
            except Exception:
                result['dns'][record.lower()]=[]
    except ImportError:
        result['dns']['additional_records']='dnspython not installed'
    # TLS connects to the already-validated IP, avoiding a second hostname resolution.
    tls_info = None
    for address in addresses:
        raw=None
        try:
            raw=socket.create_connection((address,443),timeout=3)
            ctx=ssl.create_default_context()
            with ctx.wrap_socket(raw,server_hostname=host) as tls:
                cert=tls.getpeercert(); not_after=cert.get('notAfter')
                tls_info={"verified":True,"tls_version":tls.version(),"issuer":cert.get('issuer'),"not_after":not_after}
                break
        except Exception as exc:
            tls_info={"verified":False,"error":type(exc).__name__}
        finally:
            if raw is not None:
                try: raw.close()
                except Exception: pass
    result['tls']=tls_info
    # RDAP request goes only to the fixed rdap.org service, never to the submitted host.
    domain=registrable_domain(host)
    opener=urllib.request.build_opener(_NoRedirect())
    req=urllib.request.Request('https://rdap.org/domain/'+domain,headers={'User-Agent':'PhishGuard-Intelligence/1.2','Accept':'application/rdap+json'})
    try:
        with opener.open(req,timeout=5) as response:
            payload=json.loads(response.read(1_000_000).decode('utf-8','replace'))
        events=payload.get('events',[]); created=None; expires=None
        for event in events:
            action=(event.get('eventAction') or '').lower(); date=event.get('eventDate')
            try: parsed=datetime.fromisoformat(date.replace('Z','+00:00')) if date else None
            except Exception: parsed=None
            if parsed is not None and parsed.tzinfo is None: parsed=parsed.replace(tzinfo=timezone.utc)
            if action in {'registration','registered','creation'}: created=parsed
            if action in {'expiration','expiry','expiration date'}: expires=parsed
        now=datetime.now(timezone.utc)
        result['rdap']={"status":"available","events":events[:20],"creation_date":created.isoformat() if created else None,
                        "domain_age_days":max(0,(now-created).days) if created else None,
                        "expiration_date":expires.isoformat() if expires else None,
                        "days_until_expiry":(expires-now).days if expires else None,
                        "nameservers":[x.get('ldhName') for x in payload.get('nameservers',[])[:20]]}
    except Exception as exc:
        result['rdap']={"status":"unavailable","error":type(exc).__name__}
    result['enrichment_performed']=True
    return result

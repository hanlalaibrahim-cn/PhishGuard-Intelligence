"""Validate signed, explicitly trusted mail-gateway verdict exports."""
from __future__ import annotations
import hashlib, hmac, json, os
from pathlib import Path
from email import policy
from email.parser import Parser

VALID = {'pass','fail','softfail','neutral','none','temperror','permerror','not_evaluated'}
def load_gateway_evidence(path: str | Path, raw_email: str) -> dict:
    p = Path(path).expanduser().resolve(strict=True)
    if not p.is_file() or p.stat().st_size > 256_000: raise ValueError('Gateway evidence must be a JSON file under 256 KB')
    try: data = json.loads(p.read_text(encoding='utf-8'))
    except (UnicodeError, json.JSONDecodeError) as e: raise ValueError('Gateway evidence is not valid UTF-8 JSON') from e
    gateway_id = str(data.get('gateway_id','')).strip()
    trusted = {x.strip() for x in os.getenv('PHISHGUARD_TRUSTED_GATEWAYS','').split(',') if x.strip()}
    secret = os.getenv('PHISHGUARD_GATEWAY_HMAC_SECRET','')
    if not trusted or gateway_id not in trusted: raise ValueError('Gateway is not trusted. Configure PHISHGUARD_TRUSTED_GATEWAYS with the exact gateway_id.')
    if not secret: raise ValueError('PHISHGUARD_GATEWAY_HMAC_SECRET is required to verify signed gateway evidence')
    signature = str(data.get('signature',''))
    signed = {k:v for k,v in data.items() if k != 'signature'}
    canonical = json.dumps(signed,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode('utf-8')
    expected_signature = hmac.new(secret.encode('utf-8'),canonical,hashlib.sha256).hexdigest()
    if not hmac.compare_digest(signature,expected_signature): raise ValueError('Gateway evidence signature verification failed')
    msg = Parser(policy=policy.default).parsestr(raw_email, headersonly=True)
    expected = str(msg.get('Message-ID','')).strip()
    supplied = str(data.get('message_id','')).strip()
    if not expected or not supplied or expected != supplied: raise ValueError('Gateway evidence Message-ID does not match the analysed email')
    auth = data.get('authentication')
    if not isinstance(auth,dict): raise ValueError('Gateway evidence must contain an authentication object')
    result = {}
    for mechanism in ('spf','dkim','dmarc'):
        value = str(auth.get(mechanism,'not_evaluated')).lower()
        if value not in VALID: raise ValueError(f'Invalid {mechanism} verdict')
        result[mechanism] = value
    return {'status':'trusted_gateway_evidence','gateway_id':gateway_id,'message_id':supplied,'received_at':data.get('received_at'),'authentication':result,'source_record':p.name,'signature_verified':True,'trust_basis':'HMAC-SHA256_signature_gateway_allowlist_and_message_id_match','note':'Evidence integrity depends on secure handling of the shared HMAC secret and gateway export process.'}

"""Explicit CAPE API adapter. No local sample execution or automatic submission."""
from __future__ import annotations
import json, os, re, urllib.request, urllib.error
from pathlib import Path
from urllib.parse import urlparse
from phishguard.operations.attachments import _regular_file

class SandboxError(RuntimeError): pass

def _config():
    base=os.getenv('PHISHGUARD_CAPE_API_URL','').rstrip('/')
    if not base: raise SandboxError('Sandbox is not configured. Set PHISHGUARD_CAPE_API_URL to your isolated CAPE API endpoint.')
    parsed=urlparse(base)
    if parsed.scheme not in {'http','https'} or not parsed.netloc: raise SandboxError('CAPE API URL must be an absolute HTTP(S) URL')
    if parsed.username or parsed.password or parsed.query or parsed.fragment: raise SandboxError('Do not embed credentials, query parameters or fragments in the CAPE API URL; use PHISHGUARD_CAPE_API_TOKEN')
    if parsed.scheme!='https' and parsed.hostname not in {'localhost','127.0.0.1','::1'}: raise SandboxError('Non-loopback CAPE endpoints must use HTTPS')
    return base, os.getenv('PHISHGUARD_CAPE_API_TOKEN','')

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

def _open(req, timeout):
    opener=urllib.request.build_opener(_NoRedirect)
    return opener.open(req,timeout=timeout)

def _request(path, data=None, content_type='application/json', timeout=30):
    base,token=_config(); headers={'Accept':'application/json'}
    if token: headers['Authorization']='Token '+token
    body=None
    if data is not None:
        body=json.dumps(data).encode(); headers['Content-Type']=content_type
    req=urllib.request.Request(base+'/'+path.lstrip('/'),data=body,headers=headers,method='POST' if body is not None else 'GET')
    try:
        with _open(req,timeout=timeout) as r:
            raw=r.read(5*1024*1024+1)
            if len(raw)>5*1024*1024: raise SandboxError('Sandbox response exceeded 5 MB limit')
            return json.loads(raw.decode('utf-8'))
    except (urllib.error.URLError,TimeoutError,UnicodeError,json.JSONDecodeError) as e: raise SandboxError(f'Sandbox API request failed: {type(e).__name__}') from e

def _valid_task_id(task_id: str):
    if not re.fullmatch(r'[0-9]{1,12}', str(task_id)): raise SandboxError('CAPE task ID must be numeric')
    return str(task_id)
def check(): return _request('apiv2/cuckoo/status/')
def status(task_id: str): return _request(f'apiv2/tasks/view/{_valid_task_id(task_id)}/')
def report(task_id: str): return _request(f'apiv2/tasks/get/report/{_valid_task_id(task_id)}/')

def submit(path: str, confirmed: bool):
    if not confirmed: raise SandboxError('Sample submission requires --confirm-upload. The file will be transferred to the configured sandbox.')
    p=_regular_file(path); base,token=_config()
    if p.stat().st_size>50*1024*1024: raise SandboxError('Sandbox submission limit is 50 MB')
    boundary='----PhishGuardBoundary7MA4YWxkTrZu0gW'
    payload=p.read_bytes()
    safe_name=re.sub(r'[\r\n\"]','_',p.name)
    body=(f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="{safe_name}"\r\nContent-Type: application/octet-stream\r\n\r\n').encode()+payload+f'\r\n--{boundary}--\r\n'.encode()
    headers={'Content-Type':f'multipart/form-data; boundary={boundary}','Accept':'application/json'}
    if token: headers['Authorization']='Token '+token
    req=urllib.request.Request(base+'/apiv2/tasks/create/file/',data=body,headers=headers,method='POST')
    try:
        with _open(req,timeout=60) as r:
            raw=r.read(1024*1024+1)
            if len(raw)>1024*1024: raise SandboxError('Sandbox submission response exceeded 1 MB')
            return json.loads(raw.decode('utf-8'))
    except (urllib.error.URLError,TimeoutError,UnicodeError,json.JSONDecodeError) as e: raise SandboxError(f'Sandbox submission failed: {type(e).__name__}') from e

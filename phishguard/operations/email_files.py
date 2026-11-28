"""Explicit, bounded extraction of email attachments for subsequent scanning."""
from __future__ import annotations
import hashlib, re
from email import policy
from email.parser import Parser
from pathlib import Path

MAX_ATTACHMENTS = 20
MAX_ATTACHMENT_BYTES = 50 * 1024 * 1024
MAX_TOTAL_BYTES = 200 * 1024 * 1024

def extract_attachments(raw_email: str, destination: str | Path) -> list[dict]:
    root = Path(destination).expanduser()
    if root.exists() and root.is_symlink(): raise ValueError('Attachment destination cannot be a symbolic link')
    root.mkdir(parents=True,exist_ok=True)
    root = root.resolve(strict=True)
    if not root.is_dir(): raise ValueError('Attachment destination must be a directory')
    msg = Parser(policy=policy.default).parsestr(raw_email,headersonly=False)
    items=[]; total=0
    for part in msg.walk():
        if part.is_multipart(): continue
        filename=part.get_filename()
        if not filename and part.get_content_disposition() != 'attachment': continue
        if len(items) >= MAX_ATTACHMENTS: raise ValueError(f'Email exceeds the {MAX_ATTACHMENTS}-attachment extraction limit')
        payload=part.get_payload(decode=True) or b''
        if len(payload)>MAX_ATTACHMENT_BYTES: raise ValueError(f'Attachment {filename or "unnamed"} exceeds the 50 MB extraction limit')
        total += len(payload)
        if total>MAX_TOTAL_BYTES: raise ValueError('Email attachments exceed the 200 MB total extraction limit')
        original = Path(str(filename or 'attachment.bin')).name
        safe = re.sub(r'[^A-Za-z0-9._-]+','_',original).strip('._') or 'attachment.bin'
        digest=hashlib.sha256(payload).hexdigest()
        target=root/f'{digest[:12]}_{safe}'
        with target.open('xb') as f: f.write(payload)
        items.append({'original_filename':str(filename or 'unnamed-attachment'),'saved_as':str(target),'size_bytes':len(payload),'sha256':digest,'content_type':part.get_content_type(),'execution_performed':False})
    return items

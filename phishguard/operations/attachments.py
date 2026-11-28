"""Safe, non-executing attachment inspection and optional AV/YARA adapters."""
from __future__ import annotations
import hashlib, importlib.util, shutil, subprocess, zipfile
from pathlib import Path
from typing import Any

MAX_FILE_BYTES = 100 * 1024 * 1024
MAX_ARCHIVE_MEMBERS = 5000
MAX_ARCHIVE_UNCOMPRESSED = 500 * 1024 * 1024
DANGEROUS_EXTENSIONS = {'.exe','.dll','.scr','.com','.pif','.bat','.cmd','.ps1','.vbs','.vbe','.js','.jse','.wsf','.hta','.lnk','.iso','.img','.msi','.jar','.docm','.xlsm','.pptm','.xll'}
MAGIC = [(b'MZ','PE/DOS executable'),(b'%PDF-','PDF document'),(b'PK\x03\x04','ZIP container'),(b'\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1','OLE compound document'),(b'\x7fELF','ELF executable'),(b'\x89PNG\r\n\x1a\n','PNG image'),(b'\xff\xd8\xff','JPEG image'),(b'GIF87a','GIF image'),(b'GIF89a','GIF image')]

def _regular_file(path: str | Path) -> Path:
    p = Path(path).expanduser()
    if p.is_symlink(): raise ValueError('Symbolic links are not accepted for attachment analysis')
    p = p.resolve(strict=True)
    if not p.is_file(): raise ValueError('Input must be a regular file')
    if p.stat().st_size > MAX_FILE_BYTES: raise ValueError(f'File exceeds the {MAX_FILE_BYTES // (1024*1024)} MB analysis limit')
    return p

def inspect_file(path: str | Path) -> dict[str, Any]:
    p = _regular_file(path)
    h = hashlib.sha256(); head = b''
    with p.open('rb') as f:
        head = f.read(8192); h.update(head)
        for chunk in iter(lambda: f.read(1024 * 1024), b''): h.update(chunk)
    ext = p.suffix.lower()
    detected = next((label for magic,label in MAGIC if head.startswith(magic)), 'unknown / text / unsupported')
    findings = []
    if ext in DANGEROUS_EXTENSIONS: findings.append({'code':'executable_or_active_extension','severity':'high','detail':f'File extension {ext} can contain executable or active content.'})
    if ext in {'.pdf','.doc','.docx','.xls','.xlsx','.ppt','.pptx','.jpg','.jpeg','.png'} and detected in {'PE/DOS executable','ELF executable'}:
        findings.append({'code':'extension_magic_mismatch','severity':'critical','detail':f'Extension {ext} does not match detected {detected} content.'})
    if p.name.lower().count('.') >= 2 and any(p.name.lower().endswith(x) for x in DANGEROUS_EXTENSIONS):
        findings.append({'code':'double_extension','severity':'high','detail':'Filename contains multiple extensions and ends in an active/executable extension.'})
    archive = {'is_zip':False,'member_count':0,'uncompressed_bytes':0,'suspicious_members':[],'macro_project_present':False,'encrypted_members':0,'path_traversal_members':[],'inspection':'not_applicable'}
    if zipfile.is_zipfile(p):
        archive['is_zip'] = True
        try:
            with zipfile.ZipFile(p) as z:
                infos = z.infolist(); archive['member_count'] = len(infos)
                archive['uncompressed_bytes'] = sum(max(0,x.file_size) for x in infos)
                archive['suspicious_members'] = [x.filename for x in infos if Path(x.filename).suffix.lower() in DANGEROUS_EXTENSIONS][:100]
                archive['macro_project_present'] = any(x.filename.lower().endswith('vbaproject.bin') for x in infos)
                archive['encrypted_members'] = sum(1 for x in infos if x.flag_bits & 0x1)
                archive['path_traversal_members'] = [x.filename for x in infos if x.filename.startswith(('/', '\\\\')) or (':' in x.filename.split('/')[0]) or '..' in x.filename.replace('\\','/').split('/')][:100]
                if archive['macro_project_present']:
                    findings.append({'code':'office_vba_macro_project','severity':'high','detail':'Archive contains a VBA project payload. This is an indicator only; macro code was not extracted or executed.'})
                if archive['encrypted_members']:
                    findings.append({'code':'encrypted_archive_members','severity':'medium','detail':'Archive contains encrypted members that may not be inspectable by all scanners.'})
                if archive['path_traversal_members']:
                    findings.append({'code':'archive_path_traversal_names','severity':'high','detail':'Archive contains member names with absolute or parent-directory path components. No extraction was performed.'})
                if len(infos) > MAX_ARCHIVE_MEMBERS or archive['uncompressed_bytes'] > MAX_ARCHIVE_UNCOMPRESSED:
                    findings.append({'code':'archive_resource_limit','severity':'high','detail':'Archive exceeds safe metadata inspection limits.'})
                if archive['suspicious_members']:
                    findings.append({'code':'archive_contains_active_content','severity':'high','detail':'Archive contains filenames with executable or active-content extensions.'})
                archive['inspection'] = 'metadata_only_no_extraction'
        except (OSError, zipfile.BadZipFile, RuntimeError):
            archive['inspection'] = 'failed_or_malformed'
            findings.append({'code':'malformed_archive','severity':'medium','detail':'Archive metadata could not be read safely.'})
    return {'path':str(p),'filename':p.name,'size_bytes':p.stat().st_size,'extension':ext,'detected_type':detected,'sha256':h.hexdigest(),'archive':archive,'findings':findings,'execution_performed':False,'extraction_performed':False}

def scan_file(path: str | Path, timeout: int = 120, yara_rules: str | None = None) -> dict[str, Any]:
    info = inspect_file(path); p = Path(info['path']); engines = {}
    clamscan = shutil.which('clamscan')
    if clamscan:
        try:
            r = subprocess.run([clamscan, '--no-summary', str(p)], capture_output=True, text=True, timeout=timeout, check=False)
            engines['clamav'] = {'available':True,'returncode':r.returncode,'status':'clean' if r.returncode == 0 else 'infected' if r.returncode == 1 else 'error','output':(r.stdout + r.stderr)[-4000:]}
        except subprocess.TimeoutExpired:
            engines['clamav'] = {'available':True,'status':'timeout','detail':f'ClamAV exceeded {timeout} seconds'}
    else: engines['clamav'] = {'available':False,'status':'not_installed','detail':'Install ClamAV and ensure clamscan is on PATH.'}
    yara_binary = shutil.which('yara')
    yara_python = importlib.util.find_spec('yara') is not None
    if yara_rules:
        rules = Path(yara_rules).expanduser().resolve(strict=True)
        if not rules.is_file(): raise ValueError('YARA rules path must be a regular file')
        if yara_python:
            try:
                import yara
                compiled = yara.compile(filepath=str(rules))
                matches = compiled.match(str(p), timeout=timeout)
                names = [str(x) for x in matches[:100]]
                engines['yara'] = {'available':True,'status':'matches' if names else 'no_match','matches':names,'backend':'yara-python'}
            except TimeoutError: engines['yara'] = {'available':True,'status':'timeout','backend':'yara-python'}
            except Exception as exc: engines['yara'] = {'available':True,'status':'error','detail':type(exc).__name__,'backend':'yara-python'}
        elif yara_binary:
            try:
                r = subprocess.run([yara_binary, '-r', str(rules), str(p)], capture_output=True, text=True, timeout=timeout, check=False)
                engines['yara'] = {'available':True,'status':'matches' if r.returncode == 0 and r.stdout.strip() else 'no_match' if r.returncode == 0 else 'error','matches':r.stdout.splitlines()[:100],'output':r.stderr[-2000:],'backend':'yara-cli'}
            except subprocess.TimeoutExpired: engines['yara'] = {'available':True,'status':'timeout','backend':'yara-cli'}
        else: engines['yara'] = {'available':False,'status':'not_installed','detail':'Install yara-python or the YARA command-line executable.'}
    else: engines['yara'] = {'available':bool(yara_binary or yara_python),'status':'not_configured','detail':'Supply --yara-rules to run local YARA rules.'}
    statuses = [x.get('status') for x in engines.values()]
    if 'infected' in statuses or 'matches' in statuses: verdict = 'malicious_or_rule_matched'
    elif any(x in {'error','timeout'} for x in statuses): verdict = 'inconclusive'
    elif all(x in {'not_installed','not_configured'} for x in statuses): verdict = 'not_scanned'
    elif 'clean' in statuses and all(x in {'clean','no_match','not_configured','not_installed'} for x in statuses): verdict = 'no_detection_by_available_engines'
    else: verdict = 'inconclusive'
    return {**info,'antivirus_engines':engines,'antivirus_verdict':verdict,'limitations':['A clean result means no detection by the configured engines, not proof of safety.','Encrypted or password-protected content may not be inspectable.','Files are not executed, detonated, or extracted.','Sandbox detonation is a separate, explicitly submitted operation.']}

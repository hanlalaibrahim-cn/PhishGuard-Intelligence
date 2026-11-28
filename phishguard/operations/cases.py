"""Local SQLite case/evidence store for analyst-led investigations."""
from __future__ import annotations
import json, os, sqlite3, uuid
from datetime import datetime, timezone
from pathlib import Path

DEFAULT_DB = Path.home()/'.phishguard'/'cases.sqlite3'
def _connect(db: str | Path | None = None):
    path = Path(db).expanduser() if db else Path(os.getenv('PHISHGUARD_CASE_DB', str(DEFAULT_DB))).expanduser()
    path.parent.mkdir(parents=True,exist_ok=True)
    c=sqlite3.connect(path); c.row_factory=sqlite3.Row
    c.execute('PRAGMA foreign_keys=ON')
    c.execute('CREATE TABLE IF NOT EXISTS cases (case_id TEXT PRIMARY KEY, title TEXT NOT NULL, status TEXT NOT NULL, created_at TEXT NOT NULL)')
    c.execute('CREATE TABLE IF NOT EXISTS evidence (id INTEGER PRIMARY KEY AUTOINCREMENT, case_id TEXT NOT NULL REFERENCES cases(case_id), kind TEXT NOT NULL, source TEXT NOT NULL, sha256 TEXT, result_json TEXT NOT NULL, created_at TEXT NOT NULL)')
    c.commit(); return c

def create_case(title: str, db=None):
    if not title.strip(): raise ValueError('Case title cannot be empty')
    case_id='PG-'+uuid.uuid4().hex[:10].upper(); now=datetime.now(timezone.utc).isoformat()
    with _connect(db) as c: c.execute('INSERT INTO cases VALUES (?,?,?,?)',(case_id,title.strip(),'open',now))
    return {'case_id':case_id,'title':title.strip(),'status':'open','created_at':now}

def add_evidence(case_id: str, kind: str, source: str, result: dict, sha256=None, db=None):
    now=datetime.now(timezone.utc).isoformat()
    with _connect(db) as c:
        if not c.execute('SELECT 1 FROM cases WHERE case_id=?',(case_id,)).fetchone(): raise ValueError(f'Unknown case: {case_id}')
        cur=c.execute('INSERT INTO evidence(case_id,kind,source,sha256,result_json,created_at) VALUES (?,?,?,?,?,?)',(case_id,kind,source,sha256,json.dumps(result,ensure_ascii=False),now))
        return {'evidence_id':cur.lastrowid,'case_id':case_id,'kind':kind,'source':source,'sha256':sha256,'created_at':now}

def get_case(case_id: str, db=None):
    with _connect(db) as c:
        case=c.execute('SELECT * FROM cases WHERE case_id=?',(case_id,)).fetchone()
        if not case: raise ValueError(f'Unknown case: {case_id}')
        evidence=[{**dict(x),'result':json.loads(x['result_json'])} for x in c.execute('SELECT * FROM evidence WHERE case_id=? ORDER BY id',(case_id,))]
    return {'case':dict(case),'evidence':evidence}

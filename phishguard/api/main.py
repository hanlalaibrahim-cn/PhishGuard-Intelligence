from __future__ import annotations

import os
from pathlib import Path
from urllib.parse import urlsplit

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from phishguard.core.scoring import analyze_url
from phishguard.intelligence.content import analyze_html
from phishguard.intelligence.email_analysis import analyze_email


STATIC = Path(__file__).resolve().parents[1] / "static"
ENABLE_API_DOCS = os.getenv("PHISHGUARD_ENABLE_API_DOCS", "0").strip().lower() in {"1", "true", "yes"}
LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1"}
TEST_HOSTS = {"testserver"}

app = FastAPI(
    title="PhishGuard Intelligence API",
    version="1.5.1",
    description="Local-first phishing URL and email investigation API.",
    docs_url="/docs" if ENABLE_API_DOCS else None,
    redoc_url="/redoc" if ENABLE_API_DOCS else None,
    openapi_url="/openapi.json" if ENABLE_API_DOCS else None,
)
app.mount("/static", StaticFiles(directory=STATIC), name="static")


class URLRequest(BaseModel):
    url: str = Field(min_length=1, max_length=4096)
    enrich: bool = False


class BatchRequest(BaseModel):
    urls: list[str] = Field(min_length=1, max_length=500)
    enrich: bool = False


class HTMLRequest(BaseModel):
    html: str = Field(min_length=1, max_length=1_000_000)
    page_url: str = Field(default="https://unknown.invalid/", max_length=4096)


class EmailRequest(BaseModel):
    raw_email: str = Field(min_length=1, max_length=2_000_000)
    enrich: bool = False


def _security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; "
        "frame-ancestors 'none'; form-action 'self'"
    )
    response.headers["Cache-Control"] = "no-store"
    return response


@app.middleware("http")
async def local_browser_security(request: Request, call_next):
    host = (request.url.hostname or "").lower().rstrip(".")
    allowed_hosts = LOCAL_HOSTS | (TEST_HOSTS if os.getenv("PYTEST_CURRENT_TEST") else set())
    rejection = None
    if host not in allowed_hosts:
        rejection = JSONResponse(
            {"detail": "PhishGuard API accepts local connections only."}, status_code=403
        )
    else:
        origin = request.headers.get("origin")
        if origin:
            parsed = urlsplit(origin)
            origin_host = (parsed.hostname or "").lower().rstrip(".")
            origin_scheme_ok = parsed.scheme in {"http", "https"}
            if origin_host not in LOCAL_HOSTS or not origin_scheme_ok:
                rejection = JSONResponse(
                    {"detail": "Cross-origin browser requests are not allowed."}, status_code=403
                )
    response = rejection if rejection is not None else await call_next(request)
    return _security_headers(response)


@app.get("/", response_class=HTMLResponse)
def dashboard():
    return (STATIC / "index.html").read_text(encoding="utf-8")


@app.get("/api/health")
def health():
    return {
        "status": "ok",
        "service": "PhishGuard Intelligence",
        "version": "1.5.1",
        "analysis_mode": "passive_by_default",
        "active_enrichment": "opt_in",
    }


@app.post("/api/analyze")
def analyze(req: URLRequest):
    try:
        return analyze_url(req.url, enrich=req.enrich)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(
            status_code=502, detail=f"URL analysis failed safely: {type(exc).__name__}"
        ) from exc


@app.post("/api/analyze/batch")
def analyze_batch(req: BatchRequest):
    results = []
    for raw in req.urls:
        try:
            results.append(analyze_url(raw, enrich=req.enrich))
        except ValueError as exc:
            results.append({"submitted_url": raw, "error": str(exc)})
        except Exception as exc:
            results.append({"submitted_url": raw, "error": f"Analysis unavailable: {type(exc).__name__}"})
    return {"total": len(results), "results": results}


@app.post("/api/analyze/html")
def analyze_html_endpoint(req: HTMLRequest):
    try:
        return analyze_html(req.html, req.page_url)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(
            status_code=500, detail=f"HTML inspection failed safely: {type(exc).__name__}"
        ) from exc


@app.post("/api/analyze/email")
def analyze_email_endpoint(req: EmailRequest):
    try:
        return analyze_email(req.raw_email, enrich=req.enrich)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(
            status_code=500, detail=f"Email analysis failed safely: {type(exc).__name__}"
        ) from exc

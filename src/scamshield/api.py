"""HTTP API and web UI.  Run:  uvicorn scamshield.api:app --reload"""

from __future__ import annotations

import time
from collections import defaultdict, deque
from contextlib import asynccontextmanager
from importlib import resources

from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

from . import service
from .schemas import ShieldResult
from .tracing import setup_tracing

MAX_CHARS = 4000
MAX_IMAGE_BYTES = 5 * 1024 * 1024
RATE_LIMIT = 20  # requests per minute per client, protects your LLM budget


@asynccontextmanager
async def lifespan(_: FastAPI):
    setup_tracing()
    yield


app = FastAPI(title="Scam Shield", version="0.1.0", lifespan=lifespan)
_hits: dict[str, deque[float]] = defaultdict(deque)


def _rate_limit(request: Request) -> None:
    key = request.client.host if request.client else "anon"
    now = time.monotonic()
    # Forget idle clients so the table cannot grow without bound.
    for k in [k for k, v in _hits.items() if not v or now - v[-1] > 60]:
        del _hits[k]
    q = _hits[key]
    while q and now - q[0] > 60:
        q.popleft()
    if len(q) >= RATE_LIMIT:
        raise HTTPException(429, "Too many requests, try again in a minute.")
    q.append(now)


class AnalyzeRequest(BaseModel):
    text: str = Field(min_length=1, max_length=MAX_CHARS)


@app.get("/health")
def health() -> dict:
    chain = service.model_chain()
    return {
        "ok": True,
        "engine": "agent" if chain else "rules",
        "model": chain[0] if chain else None,
        "fallbacks": chain[1:],
    }


@app.post("/api/analyze", response_model=ShieldResult)
async def analyze_text(body: AnalyzeRequest, request: Request) -> ShieldResult:
    _rate_limit(request)
    return await service.analyze(body.text)


@app.post("/api/analyze-image", response_model=ShieldResult)
async def analyze_image(request: Request, image: UploadFile = File(...), text: str = Form("")) -> ShieldResult:
    _rate_limit(request)
    if image.content_type not in {"image/png", "image/jpeg", "image/webp"}:
        raise HTTPException(415, "Upload a PNG, JPEG or WEBP screenshot.")
    data = await image.read(MAX_IMAGE_BYTES + 1)
    if len(data) > MAX_IMAGE_BYTES:
        raise HTTPException(413, "Screenshot must be under 5 MB.")
    try:
        return await service.analyze(text[:MAX_CHARS], image=data, media_type=image.content_type)
    except service.ModelUnavailable as e:
        raise HTTPException(503, str(e)) from e
    except ValueError as e:
        raise HTTPException(400, str(e)) from e


@app.get("/", response_class=HTMLResponse)
def index() -> str:
    return resources.files("scamshield").joinpath("static/index.html").read_text(encoding="utf-8")

"""FastAPI server for CipherGauge — Password Strength Analyzer & Security Lab."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from app.analyzer import HASH_ALGORITHMS_REFERENCE, analyze_password
from app.generator import generate_passphrase, generate_password
from app.models import (
    AnalyzeRequest,
    GeneratePassphraseRequest,
    GeneratePasswordRequest,
)
from app.wordlists import COMMON_PASSWORDS, PASSPHRASE_WORDS

BASE_DIR = Path(__file__).resolve().parent.parent
STATIC_DIR = BASE_DIR / "static"

DEMO_SAMPLES: list[dict[str, str]] = [
    {
        "label": "Classic weak",
        "password": "password123",
        "hint": "Top common password + simple digits",
    },
    {
        "label": "Keyboard + year",
        "password": "Qwerty2025!",
        "hint": "Looks complex, yet easily cracked",
    },
    {
        "label": "Leetspeak trap",
        "password": "P@ssw0rd!",
        "hint": "Substitution fools naive meters",
    },
    {
        "label": "Word + date",
        "password": "Winter@1999!",
        "hint": "Dictionary word + birth year",
    },
    {
        "label": "Passphrase",
        "password": "amber-lantern-prairie-quartz-velvet",
        "hint": "xkcd #936 style memorable length",
    },
    {
        "label": "Random CSPRNG",
        "password": "k9#Vm2!xQ7&pL4$zR8@n",
        "hint": "High-entropy 20-char random key",
    },
]

app = FastAPI(
    title="CipherGauge — Password Strength Analyzer",
    description=(
        "Local, privacy-first password strength analyzer, pattern detector, "
        "crack-time simulator, and CSPRNG password/passphrase generator."
    ),
    version="1.0.0",
)


@app.middleware("http")
async def add_security_headers(request: Request, call_next: Any) -> Any:
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["X-Frame-Options"] = "DENY"
    if request.url.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate"
        response.headers["Pragma"] = "no-cache"
    return response


@app.get("/api/health")
def health_check() -> dict[str, Any]:
    return {
        "status": "ok",
        "common_passwords_loaded": len(COMMON_PASSWORDS),
        "passphrase_wordlist_size": len(PASSPHRASE_WORDS),
    }


@app.post("/api/analyze")
def api_analyze(payload: AnalyzeRequest) -> dict[str, Any]:
    return analyze_password(payload.password)


@app.post("/api/generate/password")
def api_generate_password(payload: GeneratePasswordRequest) -> dict[str, Any]:
    try:
        return generate_password(
            length=payload.length,
            include_uppercase=payload.include_uppercase,
            include_lowercase=payload.include_lowercase,
            include_digits=payload.include_digits,
            include_symbols=payload.include_symbols,
            exclude_ambiguous=payload.exclude_ambiguous,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/generate/passphrase")
def api_generate_passphrase(payload: GeneratePassphraseRequest) -> dict[str, Any]:
    return generate_passphrase(
        word_count=payload.word_count,
        separator=payload.separator,
        capitalize=payload.capitalize,
        include_number=payload.include_number,
        include_symbol=payload.include_symbol,
    )


@app.get("/api/demo/samples")
def api_demo_samples() -> dict[str, Any]:
    return {"samples": DEMO_SAMPLES}


@app.get("/api/reference/hashes")
def api_reference_hashes() -> dict[str, Any]:
    return {"algorithms": list(HASH_ALGORITHMS_REFERENCE)}


if STATIC_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


@app.get("/", include_in_schema=False)
def serve_index() -> Any:
    index_path = STATIC_DIR / "index.html"
    if not index_path.exists():
        return JSONResponse({"detail": "Frontend assets not found."}, status_code=404)
    return FileResponse(str(index_path))

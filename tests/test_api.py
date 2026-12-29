"""API route and security-header tests for the FastAPI application."""

from __future__ import annotations

import pytest
from fastapi import HTTPException

from app.main import (
    api_analyze,
    api_demo_samples,
    api_generate_passphrase,
    api_generate_password,
    api_reference_hashes,
    health_check,
    serve_index,
)
from app.models import (
    AnalyzeRequest,
    GeneratePassphraseRequest,
    GeneratePasswordRequest,
)


def test_health_endpoint() -> None:
    data = health_check()
    assert data["status"] == "ok"
    assert data["common_passwords_loaded"] > 100
    assert data["passphrase_wordlist_size"] > 500


def test_analyze_endpoint() -> None:
    data = api_analyze(AnalyzeRequest(password="Qwerty2025!"))
    assert data["empty"] is False
    assert data["level"] == 0
    assert len(data["patterns"]) >= 2


def test_generate_password_endpoint_and_validation() -> None:
    data = api_generate_password(GeneratePasswordRequest(length=18))
    assert len(data["value"]) == 18
    assert data["mode"] == "password"

    with pytest.raises(HTTPException) as exc:
        api_generate_password(
            GeneratePasswordRequest(
                include_uppercase=False,
                include_lowercase=False,
                include_digits=False,
                include_symbols=False,
            )
        )
    assert exc.value.status_code == 400


def test_generate_passphrase_endpoint() -> None:
    data = api_generate_passphrase(
        GeneratePassphraseRequest(word_count=5, separator=".", include_number=True)
    )
    assert len(data["value"].split(".")) == 5
    assert data["mode"] == "passphrase"


def test_demo_samples_and_hash_reference_endpoints() -> None:
    samples = api_demo_samples()["samples"]
    assert len(samples) >= 5
    hashes = api_reference_hashes()["algorithms"]
    names = {a["name"] for a in hashes}
    assert {"MD5", "SHA-256", "bcrypt", "Argon2id"}.issubset(names)


def test_index_serves_html() -> None:
    response = serve_index()
    assert response.status_code == 200
    assert "index.html" in str(response.path)

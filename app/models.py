"""Pydantic request schemas for the CipherGauge API."""

from __future__ import annotations

from pydantic import BaseModel, Field


class AnalyzeRequest(BaseModel):
    password: str = Field(
        default="",
        max_length=256,
        description="Candidate password to analyze locally in memory.",
    )


class GeneratePasswordRequest(BaseModel):
    length: int = Field(default=20, ge=8, le=64)
    include_uppercase: bool = True
    include_lowercase: bool = True
    include_digits: bool = True
    include_symbols: bool = True
    exclude_ambiguous: bool = False


class GeneratePassphraseRequest(BaseModel):
    word_count: int = Field(default=5, ge=3, le=8)
    separator: str = Field(default="-", max_length=1)
    capitalize: bool = True
    include_number: bool = False
    include_symbol: bool = False

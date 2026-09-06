"""
scanner/llm paketi - Token-tasarruflu LLM analist katmani.

Deterministik tarama bittikten SONRA devreye girer; bulgulari yorumlar
(triyaj / zincir / oncelik / ozet). Saglayici yoksa sessizce atlanir, tarama
aynen calisir. Ayrinti: scanner/llm/analyst.py
"""
from __future__ import annotations

from .analyst import (
    DEFAULT_MODEL,
    LLMAnalysis,
    LLMConfig,
    analyze,
    build_digest,
    is_available,
)

__all__ = [
    "DEFAULT_MODEL",
    "LLMAnalysis",
    "LLMConfig",
    "analyze",
    "build_digest",
    "is_available",
]

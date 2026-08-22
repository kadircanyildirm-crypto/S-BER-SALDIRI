"""
scanner/checks/util.py - Kontroller icin paylasilan yardimcilar.
"""
from __future__ import annotations

import difflib
import re
import secrets
from urllib.parse import urlencode

from ..models import InjectionPoint

# Yaygin SQL hata imzalari (bircok veritabani motoru).
SQL_ERROR_PATTERNS = [
    r"you have an error in your sql syntax",
    r"warning:\s*mysqli?",
    r"unclosed quotation mark after the character string",
    r"quoted string not properly terminated",
    r"pg_query\(\)|pg_exec\(\)|postgresql|psql",
    r"syntax error at or near",
    r"sqlite3?\.|sqlite error|unrecognized token|no such column",
    r"near \"[^\"]*\": syntax error",  # SQLite tipik hata bicimi
    r"ora-\d{5}",
    r"sqlstate\[",
    r"microsoft (odbc|ole db|sql server)|native client|incorrect syntax near",
    r"conversion failed when converting",
]
SQL_ERROR_RE = re.compile("|".join(SQL_ERROR_PATTERNS), re.IGNORECASE)


def unique_marker(prefix: str = "elab") -> str:
    """Yansimayi (reflection) izlemek icin benzersiz, zararsiz bir isaretci."""
    return prefix + secrets.token_hex(5)


def similarity(a: str, b: str, limit: int = 6000) -> float:
    """Iki cevap govdesinin benzerlik orani (0..1). Boolean-temelli SQLi icin."""
    return difflib.SequenceMatcher(None, a[:limit], b[:limit]).quick_ratio()


def curl_repro(ip: InjectionPoint, value: str) -> str:
    """Bulguyu elle dogrulamak icin ornek curl komutu uretir."""
    payload = ip.with_value(value)
    if ip.where == "query":
        return "curl -sk '{u}?{q}'".format(u=ip.url, q=urlencode(payload))
    body = urlencode(payload)
    return "curl -sk -X {m} '{u}' --data '{b}'".format(m=ip.method, u=ip.url, b=body)


def new_sql_errors(baseline_body: str, test_body: str):
    """Taban cevapta OLMAYIP test cevabinda BELIREN SQL hatalarini dondurur."""
    base_hits = set(m.group(0).lower() for m in SQL_ERROR_RE.finditer(baseline_body))
    test_hits = [m.group(0) for m in SQL_ERROR_RE.finditer(test_body)]
    return [h for h in test_hits if h.lower() not in base_hits]

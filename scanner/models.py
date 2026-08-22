"""
scanner/models.py - Tarayicinin temel veri yapilari.

Finding  : bir zafiyet bulgusu (rapor birimi).
Page     : ziyaret edilen bir sayfa (baslik, govde, cerezler...).
InjectionPoint : test edilecek bir girdi noktasi (query param veya form alani).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional

# Ciddiyet siralamasi (rapor sirasi ve renk icin).
SEVERITY_ORDER = {
    "Critical": 0,
    "High": 1,
    "Medium": 2,
    "Low": 3,
    "Info": 4,
}


@dataclass
class Finding:
    """Tespit edilen tek bir zafiyet / gozlem."""
    check_id: str                 # ornek: "sqli"
    title: str                    # ornek: "SQL Injection (zaman-temelli)"
    severity: str                 # Critical/High/Medium/Low/Info
    confidence: str               # Kesin / Olasi
    url: str
    method: str = "GET"
    param: Optional[str] = None   # zafiyetli parametre adi
    evidence: str = ""            # neden bu sonuca varildi (kanit)
    detail: str = ""              # zafiyetin aciklamasi
    remediation: str = ""         # nasil duzeltilir
    cwe: str = ""                 # ornek: "CWE-89"
    references: List[str] = field(default_factory=list)
    repro: str = ""               # elle tekrar icin ornek istek (curl benzeri)

    def sort_key(self):
        return (SEVERITY_ORDER.get(self.severity, 9), self.check_id, self.url)


@dataclass
class Page:
    """Ziyaret edilen bir sayfa."""
    url: str
    status: int
    headers: Dict[str, str]
    body: str
    cookies: List[Dict[str, str]] = field(default_factory=list)
    elapsed: float = 0.0


@dataclass
class InjectionPoint:
    """
    Fuzz edilecek tek bir girdi noktasi.
    params, istegin TUM parametrelerini taban (baseline) degerleriyle tutar;
    'param' ise su an test edilen alanin adidir.
    """
    method: str                   # GET / POST / PUT / DELETE / PATCH
    url: str                      # GET icin taban URL, POST icin action
    params: Dict[str, str]        # tum parametreler (baseline)
    param: str                    # fuzz edilen parametre adi
    where: str                    # "query" veya "body"
    source: str = ""              # nereden kesfedildi (form / JS / OpenAPI / HAR)
    body_kind: str = "form"       # body icin: "form" (urlencoded) veya "json"

    def with_value(self, value: str) -> Dict[str, str]:
        """Test parametresine 'value' konmus yeni bir parametre sozlugu dondurur."""
        new = dict(self.params)
        new[self.param] = value
        return new

    def label(self) -> str:
        return "{m} {u} [{p}]".format(m=self.method, u=self.url, p=self.param)

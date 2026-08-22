"""
scanner/checks/client_secrets.py - Frontend JS'te sizan sirlar.

Servis edilen JS bundle'larini (ve inline script'leri) tarar; sabit kodlanmis
API anahtari / token / ozel anahtar gibi sirlari bulur. Bunlar tanim geregi
PUBLIC'tir (tarayiciya inen her sey herkese aciktir) -> gercek risk.
Cogu ticari DAST bunu atlar; yuksek deger.
"""
from __future__ import annotations

import re
from typing import List, Set
from urllib.parse import urljoin, urlparse

from ..models import Finding
from .base import Check, ScanContext

# (etiket, regex, ciddiyet)
SECRET_PATTERNS = [
    ("AWS Access Key", r"AKIA[0-9A-Z]{16}", "Critical"),
    ("AWS Secret Key", r"(?i)aws.{0,20}['\"][0-9a-zA-Z/+]{40}['\"]", "High"),
    ("Google API Key", r"AIza[0-9A-Za-z_\-]{35}", "High"),
    ("Google OAuth", r"[0-9]+-[0-9A-Za-z_]{32}\.apps\.googleusercontent\.com", "Low"),
    ("Stripe Secret Key", r"sk_live_[0-9a-zA-Z]{20,}", "Critical"),
    ("Stripe Restricted Key", r"rk_live_[0-9a-zA-Z]{20,}", "High"),
    ("Slack Token", r"xox[baprs]-[0-9A-Za-z\-]{10,}", "High"),
    ("GitHub Token", r"gh[pousr]_[0-9A-Za-z]{36,}", "Critical"),
    ("Private Key Block", r"-----BEGIN (RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----", "Critical"),
    ("JWT (hardcoded)", r"eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}", "Low"),
    ("Firebase Secret", r"(?i)firebase.{0,20}['\"]AAAA[0-9A-Za-z_\-]{100,}['\"]", "High"),
    ("Generic API key", r"(?i)(api[_-]?key|apikey|secret[_-]?key|access[_-]?token)['\"]?\s*[:=]\s*['\"][0-9a-zA-Z_\-]{16,}['\"]", "Medium"),
    ("PayTR/Merchant key", r"(?i)(merchant[_-]?key|merchant[_-]?salt)['\"]?\s*[:=]\s*['\"][^'\"]{8,}['\"]", "High"),
]
_COMPILED = [(lbl, re.compile(rx), sev) for lbl, rx, sev in SECRET_PATTERNS]

# Yaygin yanlis-pozitifler (analytics ID'leri, ornek degerler)
_FP = re.compile(r"(?i)(example|placeholder|your[_-]|xxxx|dummy|test[_-]?key|"
                 r"G-[A-Z0-9]{6,}|UA-\d+|GTM-)")


class ClientSecretsCheck(Check):
    id = "js_secrets"
    name = "Frontend Sir Sizintisi"

    def run(self, ctx: ScanContext) -> List[Finding]:
        findings: List[Finding] = []
        seen: Set[str] = set()

        # <script src> topla + inline govdeler
        script_urls: List[str] = []
        blobs = []
        for page in ctx.pages:
            blobs.append((page.url, page.body))
            for m in re.finditer(r'<script[^>]+src=["\']([^"\']+)["\']', page.body, re.I):
                su = urljoin(page.url, m.group(1))
                if (urlparse(su).hostname or "") == (urlparse(ctx.target).hostname or ""):
                    script_urls.append(su)
        for su in list(dict.fromkeys(script_urls))[:60]:
            try:
                r = ctx.client.get(su, allow_redirects=False)
                blobs.append((su, r.text))
            except Exception:  # noqa: BLE001
                continue

        for src, blob in blobs:
            for lbl, rx, sev in _COMPILED:
                for m in rx.finditer(blob):
                    snippet = m.group(0)
                    if _FP.search(snippet):
                        continue
                    key = (lbl, snippet[:40])
                    if key in seen:
                        continue
                    seen.add(key)
                    findings.append(Finding(
                        check_id=self.id, title="Frontend'de sir: " + lbl,
                        severity=sev, confidence="Olasi", url=src, method="GET",
                        evidence="'" + lbl + "' deseni JS/HTML'de bulundu: "
                                 + snippet[:50] + ("..." if len(snippet) > 50 else ""),
                        detail="Tarayiciya inen kodda sir bulunmasi, herkesin bu "
                               "degeri gorebilecegi anlamina gelir (client-side sir "
                               "sizintisi).",
                        remediation="Sirlari frontend'e koymayin; hassas islemleri "
                                    "backend'e tasiyin, sizmis anahtarlari HEMEN iptal "
                                    "edin (rotate).",
                        cwe="CWE-615", references=[]))
        return findings

"""
scanner/checks/websocket.py - WebSocket guvenlik kontrolu.

Sayfa govdelerinde / frontend JS'te WebSocket kullanimini (ws:// veya wss://,
new WebSocket(...)) tespit eder ve iki riski raporlar:
  - ws:// (sifrelenmemis) kullanimi -> araya girme (MITM).
  - Cross-Site WebSocket Hijacking (CSWSH): el sikismada Origin dogrulanmiyorsa
    baska site kullanicinin oturumuyla soket acabilir. (El sikismayi kor test
    etmek yerine kullanim tespit edilip 'Origin dogrulamasini dogrulayin' notu
    ile posture olarak raporlanir.)

Yalnizca zaten cekilmis sayfa govdelerini tarar; ek istek gondermez.
"""
from __future__ import annotations

import re
from typing import List

from ..models import Finding
from .base import Check, ScanContext

WS_URL = re.compile(r"(wss?://[A-Za-z0-9\.\-:_/]+)", re.I)
WS_CTOR = re.compile(r"new\s+WebSocket\s*\(", re.I)

REFS = ["https://portswigger.net/web-security/websockets",
        "https://owasp.org/www-community/attacks/cross_site_websocket_hijacking"]


class WebSocketCheck(Check):
    id = "websocket"
    name = "WebSocket Guvenligi"

    def run(self, ctx: ScanContext) -> List[Finding]:
        findings: List[Finding] = []
        seen_urls = set()
        for page in list(ctx.pages)[:15]:
            body = page.body or ""
            urls = set(WS_URL.findall(body))
            has_ctor = bool(WS_CTOR.search(body))
            if not urls and not has_ctor:
                continue

            insecure = sorted(u for u in urls if u.lower().startswith("ws://"))
            secure = sorted(u for u in urls if u.lower().startswith("wss://"))

            if insecure:
                key = ("ws", page.url)
                if key not in seen_urls:
                    seen_urls.add(key)
                    findings.append(Finding(
                        check_id=self.id,
                        title="Sifrelenmemis WebSocket (ws://) kullanimi",
                        severity="Medium", confidence="Kesin", url=page.url,
                        method="GET",
                        evidence="Sayfada ws:// uc(lar)i: " + ", ".join(insecure[:3]),
                        detail="ws:// trafigi sifresizdir; araya girme (MITM) ile "
                               "mesajlar okunabilir/degistirilebilir. Ayrica el "
                               "sikismada Origin dogrulanmiyorsa CSWSH mumkundur.",
                        remediation="wss:// (TLS) kullanin; el sikismada Origin'i "
                                    "allow-list ile dogrulayin; soket icin kimlik "
                                    "dogrulama/token uygulayin.",
                        cwe="CWE-319", references=REFS,
                        repro="Govdede: " + insecure[0]))
            elif secure or has_ctor:
                key = ("wss", page.url)
                if key not in seen_urls:
                    seen_urls.add(key)
                    ev = ("wss:// uc(lar)i: " + ", ".join(secure[:3])) if secure \
                        else "new WebSocket(...) kullanimi tespit edildi."
                    findings.append(Finding(
                        check_id=self.id,
                        title="WebSocket kullanimi (Origin dogrulamasini dogrulayin)",
                        severity="Info", confidence="Olasi", url=page.url,
                        method="GET",
                        evidence=ev,
                        detail="WebSocket el sikismasi CORS'a tabi degildir; sunucu "
                               "Origin'i dogrulamazsa Cross-Site WebSocket Hijacking "
                               "(CSWSH) olabilir.",
                        remediation="El sikismada Origin basligini katι dogrulayin, "
                                    "soket icin ayri anti-CSRF/token mekanizmasi "
                                    "kullanin.",
                        cwe="CWE-346", references=REFS,
                        repro="Govdede WebSocket kullanimi: " + page.url))
        return findings

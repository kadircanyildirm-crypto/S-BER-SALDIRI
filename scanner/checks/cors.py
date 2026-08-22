"""
scanner/checks/cors.py - GERCEK CORS yanlis yapilandirmasi tespiti.

Hedefe kotu bir 'Origin' basligiyla istek atar ve cevabin
Access-Control-Allow-Origin (ACAO) / Access-Control-Allow-Credentials (ACAC)
basliklarini inceler. Tehlikeli desenler:
  - ACAO, gonderdigimiz kotu origin'i AYNEN yansitiyor  (+ ACAC:true ise kritik)
  - ACAO: null kabul ediliyor
  - ACAO: * ile birlikte ACAC: true (spec disi ama bazi yiginlar izin verir)
"""
from __future__ import annotations

from typing import List, Set
from urllib.parse import urlparse

from ..models import Finding
from .base import Check, ScanContext

EVIL_ORIGIN = "https://evil.attacker.example"
REMEDIATION = (
    "CORS icin Origin'i sunucu tarafinda katι bir allow-list ile dogrulayin; "
    "gelen Origin'i asla oldugu gibi yansitmayin. Kimlik bilgili (credentials) "
    "isteklerde ACAO: * kullanmayin ve 'null' origin'i kabul etmeyin."
)
REFS = ["https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS",
        "https://portswigger.net/web-security/cors"]


class CorsCheck(Check):
    id = "cors"
    name = "CORS Yapilandirmasi"

    def run(self, ctx: ScanContext) -> List[Finding]:
        findings: List[Finding] = []
        seen: Set[str] = set()
        # Ana sayfa + ilk birkac sayfa (ozellikle /api benzeri).
        urls = [ctx.target] + [p.url for p in ctx.pages]
        for url in urls[:8]:
            if url in seen:
                continue
            seen.add(url)
            f = self._test(ctx, url)
            if f:
                findings.append(f)
        return findings

    def _test(self, ctx: ScanContext, url: str):
        try:
            r = ctx.client.get(url, allow_redirects=False)
            r2 = ctx.client.request("GET", url,
                                    headers={"Origin": EVIL_ORIGIN})
        except Exception:  # noqa: BLE001
            return None
        acao = r2.headers.get("Access-Control-Allow-Origin", "")
        acac = r2.headers.get("Access-Control-Allow-Credentials", "").lower()

        problem = None
        sev = "Medium"
        if acao == EVIL_ORIGIN:
            problem = "ACAO gonderilen kotu Origin'i aynen yansitiyor."
            sev = "High" if acac == "true" else "Medium"
        elif acao.lower() == "null":
            problem = "ACAO 'null' origin'i kabul ediyor."
            sev = "Medium"
        elif acao == "*" and acac == "true":
            problem = "ACAO '*' ile birlikte ACAC:true (kimlik bilgili istege acik)."
            sev = "High"

        if not problem:
            return None
        return Finding(
            check_id=self.id, title="CORS yanlis yapilandirmasi", severity=sev,
            confidence="Kesin", url=url, method="GET",
            evidence=problem + " (ACAO='{a}', ACAC='{c}')".format(a=acao, c=acac),
            detail="Gevsek CORS, baska sitelerin kullanicinin oturumuyla bu kaynaktan "
                   "veri okumasina izin verebilir.",
            remediation=REMEDIATION, cwe="CWE-942", references=REFS,
            repro="curl -sk -H 'Origin: {o}' -i '{u}'".format(o=EVIL_ORIGIN, u=url),
        )

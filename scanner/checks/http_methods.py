"""
scanner/checks/http_methods.py - Riskli HTTP metodlarinin tespiti.

OPTIONS ile izin verilen metodlari (Allow basligi) okur ve TRACE metodunu
dener. Riskli durumlar:
  - TRACE etkin (Cross-Site Tracing / XST),
  - PUT/DELETE gibi durum-degistiren metodlar uygulama kokunde acik.
Yikici olmamak icin PUT/DELETE gercekten CALISTIRILMAZ; yalnizca OPTIONS'in
bildirdigi Allow listesi degerlendirilir.
"""
from __future__ import annotations

from typing import List
from urllib.parse import urlparse, urlunparse

from ..models import Finding
from .base import Check, ScanContext

RISKY = {"PUT", "DELETE", "TRACE", "CONNECT", "PATCH"}
REMEDIATION = (
    "Kullanilmayan HTTP metodlarini kapatin. TRACE'i devre disi birakin. "
    "PUT/DELETE gibi metodlari yalnizca yetkili API uclarinda ve kimlik "
    "dogrulama/erisim kontrolu ile acin."
)
REFS = ["https://owasp.org/www-project-web-security-testing-guide/"]


class HttpMethodsCheck(Check):
    id = "methods"
    name = "HTTP Metodlari"

    def run(self, ctx: ScanContext) -> List[Finding]:
        p = urlparse(ctx.target)
        root = urlunparse((p.scheme, p.netloc, "/", "", "", ""))
        findings: List[Finding] = []

        # OPTIONS
        allow = ""
        try:
            r = ctx.client.request("OPTIONS", root)
            allow = r.headers.get("Allow", "") or r.headers.get("allow", "")
        except Exception:  # noqa: BLE001
            allow = ""
        risky_allowed = sorted({m.strip().upper() for m in allow.split(",")}
                               & RISKY) if allow else []
        if risky_allowed:
            findings.append(Finding(
                check_id=self.id, title="Riskli HTTP metodlari izinli",
                severity="Low", confidence="Kesin", url=root, method="OPTIONS",
                evidence="OPTIONS 'Allow' basligi riskli metodlar bildiriyor: "
                         + ", ".join(risky_allowed) + " (Allow: " + allow + ")",
                detail="Gereksiz metodlar saldiri yuzeyini artirir.",
                remediation=REMEDIATION, cwe="CWE-650", references=REFS,
            ))

        # TRACE (gercek deneme; govde yansirsa XST)
        try:
            r = ctx.client.request("TRACE", root)
            if r.status == 200 and ("TRACE" in r.text or "trace" in r.text.lower()):
                findings.append(Finding(
                    check_id=self.id, title="TRACE metodu etkin (XST)",
                    severity="Medium", confidence="Kesin", url=root, method="TRACE",
                    evidence="TRACE istegi HTTP 200 dondurdu ve istek govdeyi yansitti.",
                    detail="TRACE, Cross-Site Tracing (XST) ile baslik/oturum "
                           "bilgisi sizmasina yardim edebilir.",
                    remediation="Web sunucusunda TRACE metodunu kapatin.",
                    cwe="CWE-693", references=REFS,
                ))
        except Exception:  # noqa: BLE001
            pass
        return findings

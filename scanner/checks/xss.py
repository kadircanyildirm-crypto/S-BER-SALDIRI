"""
scanner/checks/xss.py - GERCEK Reflected XSS tespiti.

Her girdi noktasina benzersiz bir isaretci + zararsiz ozel karakterler
enjekte eder ve cevapta bu karakterlerin KACIS YAPILMADAN yansiyip
yansimadigina bakar. Yansiyan baglami (HTML govdesi / oznitelik / <script>)
belirleyip payload'in orada gercekten calisip calismayacagini degerlendirir.
"""
from __future__ import annotations

import html
import re
from typing import List

from ..models import Finding, InjectionPoint
from .base import Check, ScanContext
from .util import curl_repro, unique_marker

REMEDIATION = (
    "Ciktiyi baglama gore kodlayin (HTML/oznitelik/JS/URL encode). Otomatik kacis "
    "yapan sablon motorlari kullanin, Content-Security-Policy uygulayin, girdiyi "
    "allow-list ile dogrulayin. Ham HTML'e kullanici verisi basmayin."
)
REFS = [
    "https://owasp.org/www-community/attacks/xss/",
    "https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html",
]


class XssCheck(Check):
    id = "xss"
    name = "Reflected XSS"

    def run(self, ctx: ScanContext) -> List[Finding]:
        findings: List[Finding] = []
        for ip in ctx.injection_points:
            f = self._test_point(ctx, ip)
            if f:
                findings.append(f)
        return findings

    def _test_point(self, ctx: ScanContext, ip: InjectionPoint):
        client = ctx.client
        marker = unique_marker("xss")
        # Ozel karakterlerin kacis yapilmadan gecip gecmedigini gormek icin sar.
        probe = "'\"<{m}>".format(m=marker)
        value = ip.params[ip.param] + probe if ip.params.get(ip.param) else probe
        try:
            r = client.send_injection(ip, value)
        except Exception:  # noqa: BLE001
            return None
        body = r.text
        if marker not in body:
            return None  # hic yansimadi -> reflected XSS yok

        # Yansima var. Ozel karakterler kacis yapilmis mi?
        raw_tag = "<{m}>".format(m=marker)
        escaped_tag = html.escape(raw_tag)  # &lt;...&gt;

        if raw_tag in body:
            # < ve > oldugu gibi cikti -> HTML enjeksiyonu mumkun.
            context = self._context(body, marker)
            severity = "High"
            evidence = ("Enjekte edilen '<{m}>' cevaba KACIS YAPILMADAN yansidi "
                        "(baglam: {c}).".format(m=marker, c=context))
            return self._finding(ip, severity, "Kesin", evidence, value)

        # Etiket kacis edilmis ama tirnaklar cikmis olabilir (oznitelik kacisi).
        if (marker in body) and ("'" + marker in body or '"' + marker in body):
            # oznitelik baglaminda tirnak kacmamis olabilir.
            if re.search(r'="[^"]*' + re.escape(marker), body) and '"' + marker in body:
                evidence = ("Isaretci bir HTML oznitelik degeri icinde yansidi ve "
                            "tirnak (\") kacis yapilmamis; oznitelikten cikilarak "
                            "XSS mumkun olabilir.")
                return self._finding(ip, "Medium", "Olasi", evidence, value)
        return None

    @staticmethod
    def _context(body: str, marker: str) -> str:
        idx = body.find(marker)
        window = body[max(0, idx - 40): idx]
        low = window.lower()
        if "<script" in low:
            return "<script> icinde"
        if re.search(r"<[a-z]+[^>]*$", low):
            return "HTML oznitelik/etiket icinde"
        return "HTML govdesinde"

    def _finding(self, ip, severity, confidence, evidence, value) -> Finding:
        return Finding(
            check_id=self.id, title="Reflected XSS", severity=severity,
            confidence=confidence, url=ip.url, method=ip.method, param=ip.param,
            evidence=evidence,
            detail="Kullanici girdisi kacis yapilmadan cevaba yansiyor; saldirgan "
                   "kurbanin tarayicisinda JavaScript calistirabilir.",
            remediation=REMEDIATION, cwe="CWE-79", references=REFS,
            repro=curl_repro(ip, value),
        )

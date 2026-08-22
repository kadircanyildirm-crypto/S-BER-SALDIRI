"""
scanner/checks/open_redirect.py - GERCEK Open Redirect tespiti.

Yonlendirme ihtimali olan parametrelere dis bir kanarya (canary) adres koyar
ve sunucunun 3xx + Location basligiyla bu dis adrese yonlendirip yonlendirmedigine
bakar. Ayrica META refresh / JS location yonlendirmelerini de kontrol eder.
"""
from __future__ import annotations

import re
from typing import List
from urllib.parse import urlparse

from ..models import Finding, InjectionPoint
from .base import Check, ScanContext
from .util import curl_repro

CANARY = "https://canary.evil.example/redirect-test"
CANARY_HOST = "canary.evil.example"

REMEDIATION = (
    "Yonlendirme hedefini allow-list ile sinirlayin; disaridan gelen tam URL'leri "
    "kabul etmeyin. Yalnizca ic, goreli yollara izin verin ve hedefi sunucu "
    "tarafinda dogrulayin."
)
REFS = [
    "https://owasp.org/www-community/attacks/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html",
]

PROBES = [CANARY, "//" + CANARY_HOST, "https:/" + "/" + CANARY_HOST]


class OpenRedirectCheck(Check):
    id = "openredirect"
    name = "Open Redirect"

    HINT = re.compile(r"url|redirect|next|return|dest|target|to|continue|goto|link",
                      re.IGNORECASE)

    def run(self, ctx: ScanContext) -> List[Finding]:
        findings: List[Finding] = []
        for ip in ctx.injection_points:
            if not self.HINT.search(ip.param):
                continue  # yalnizca yonlendirme-benzeri parametreler
            f = self._test_point(ctx, ip)
            if f:
                findings.append(f)
        return findings

    def _test_point(self, ctx: ScanContext, ip: InjectionPoint):
        client = ctx.client
        for payload in PROBES:
            try:
                r = client.send_injection(ip, payload)
            except Exception:  # noqa: BLE001
                continue
            loc = r.headers.get("Location", "")
            if r.status in (301, 302, 303, 307, 308) and CANARY_HOST in loc \
                    and (urlparse(loc).hostname == CANARY_HOST):
                return self._finding(
                    ip, "HTTP {s} Location: {l}".format(s=r.status, l=loc), payload)
            # META refresh veya JS ile yonlendirme
            if CANARY_HOST in r.text and re.search(
                    r"(http-equiv=[\"']refresh[\"'][^>]*" + re.escape(CANARY_HOST) +
                    r")|(location(\.href)?\s*=\s*[\"'][^\"']*" +
                    re.escape(CANARY_HOST) + ")", r.text, re.IGNORECASE):
                return self._finding(
                    ip, "Govdede dis adrese META/JS yonlendirmesi bulundu.", payload)
        return None

    def _finding(self, ip, evidence, value) -> Finding:
        return Finding(
            check_id=self.id, title="Open Redirect", severity="Medium",
            confidence="Kesin", url=ip.url, method=ip.method, param=ip.param,
            evidence=evidence,
            detail="Uygulama, dogrulanmamis bir hedefe yonlendiriyor; kimlik avinda "
                   "(phishing) guvenilir alan adini kullanmak icin istismar edilebilir.",
            remediation=REMEDIATION, cwe="CWE-601", references=REFS,
            repro=curl_repro(ip, value),
        )

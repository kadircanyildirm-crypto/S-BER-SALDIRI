"""
scanner/checks/header_attacks.py - Baslik tabanli saldirilar.

- CRLF / HTTP Response Splitting: parametreye \r\n + yeni baslik enjekte edip
  cevap basliklarinda gorunup gorunmedigine bakar.
- Host Header Injection: sahte Host basligiyla istek atip bu degerin cevaba
  (govde/Location) yansimasini arar (sifre-sifirlama zehirlemesi / cache poisoning).
- Clickjacking: sayfa cerceveye alinabiliyor mu (XFO ve CSP frame-ancestors yok).
"""
from __future__ import annotations

import re
from typing import List
from urllib.parse import urlparse, urlunparse

from ..models import Finding
from .base import Check, ScanContext
from .util import curl_repro


class CrlfInjectionCheck(Check):
    id = "crlf"
    name = "CRLF / Response Splitting"

    INJECTED_HEADER = "X-Elab-Injected"

    def run(self, ctx: ScanContext) -> List[Finding]:
        findings: List[Finding] = []
        for ip in ctx.injection_points:
            value = ip.params.get(ip.param, "") + "\r\n" + self.INJECTED_HEADER + ": 1"
            try:
                r = ctx.client.send_injection(ip, value)
            except Exception:  # noqa: BLE001
                continue
            # Enjekte edilen baslik cevaba dustu mu?
            hit = any(h.lower() == self.INJECTED_HEADER.lower() for h in r.headers)
            set_cookie = "elab" in r.headers.get("Set-Cookie", "").lower()
            if hit or set_cookie:
                findings.append(Finding(
                    check_id=self.id, title="CRLF Injection / HTTP Response Splitting",
                    severity="Medium", confidence="Kesin", url=ip.url,
                    method=ip.method, param=ip.param,
                    evidence="Enjekte edilen '" + self.INJECTED_HEADER +
                             "' basligi cevapta belirdi.",
                    detail="Girdi, cevap basligina satir sonu (CRLF) ile enjekte "
                           "edilebiliyor; baslik/gorunum manipulasyonu ve cache "
                           "zehirlemesine yol acabilir.",
                    remediation="Baslik/URL'ye yazilan girdilerden CR/LF karakterlerini "
                                "kaldirin; framework'un guvenli baslik API'sini kullanin.",
                    cwe="CWE-113", references=[
                        "https://owasp.org/www-community/attacks/HTTP_Response_Splitting"],
                    repro=curl_repro(ip, value)))
        return findings


class HostHeaderInjectionCheck(Check):
    id = "hostheader"
    name = "Host Header Injection"

    CANARY = "elab-canary.attacker.example"

    def run(self, ctx: ScanContext) -> List[Finding]:
        findings: List[Finding] = []
        # Ana sayfa + sifre-sifirlama benzeri sayfalar risklidir.
        urls = [ctx.target] + [p.url for p in ctx.pages]
        seen = set()
        for url in urls[:10]:
            if url in seen:
                continue
            seen.add(url)
            try:
                r = ctx.client.request("GET", url, headers={"Host": self.CANARY})
            except Exception:  # noqa: BLE001
                continue
            location = r.headers.get("Location", "")
            if self.CANARY in r.text or self.CANARY in location:
                where = "Location basligi" if self.CANARY in location else "govde"
                findings.append(Finding(
                    check_id=self.id, title="Host Header Injection", severity="Medium",
                    confidence="Kesin", url=url, method="GET",
                    evidence="Sahte 'Host: " + self.CANARY + "' degeri " + where +
                             " icinde yansidi.",
                    detail="Uygulama Host basligini guvenmeden kullaniyor ve degeri "
                           + where + " icinde yansitiyor. Dogrulanan birincil risk: "
                           "onunde paylasimli/CDN onbellek varsa web cache poisoning "
                           "ve (govdeye yansiyorsa canonical/link uzerinden) SEO "
                           "manipulasyonu. Mutlak baglantilar -ozellikle e-posta/parola "
                           "sifirlama- Host'tan uretiliyorsa baglanti zehirlemesi de "
                           "mumkundur; bunu uygulamanin URL uretim koduna bakarak "
                           "dogrulayin (cogu uygulama bunu sabit bir taban URL'den uretir).",
                    remediation="Host basligini bir allow-list ile dogrulayin; "
                                "mutlak URL'leri sabit, yapilandirilmis alan adindan "
                                "uretin, gelen Host'a guvenmeyin.",
                    cwe="CWE-644", references=[
                        "https://portswigger.net/web-security/host-header"],
                    repro="curl -sk -H 'Host: " + self.CANARY + "' '" + url + "'"))
        return findings


class ClickjackingCheck(Check):
    id = "clickjacking"
    name = "Clickjacking (cerceveleme)"

    def run(self, ctx: ScanContext) -> List[Finding]:
        if not ctx.pages:
            return []
        page = ctx.pages[0]
        lower = {k.lower(): v for k, v in page.headers.items()}
        xfo = lower.get("x-frame-options", "")
        csp = lower.get("content-security-policy", "")
        framable = (not xfo) and ("frame-ancestors" not in csp.lower())
        if not framable:
            return []
        return [Finding(
            check_id=self.id, title="Clickjacking'e acik (cerceveleme engellenmemis)",
            severity="Medium", confidence="Kesin", url=page.url, method="GET",
            evidence="Ne X-Frame-Options ne de CSP frame-ancestors mevcut; sayfa "
                     "<iframe> ile baska sitede cerceveye alinabilir.",
            detail="Saldirgan, sayfayi seffaf bir iframe'de gizleyip kullaniciya "
                   "farkinda olmadan tiklatabilir (UI redressing).",
            remediation="X-Frame-Options: DENY (veya SAMEORIGIN) ekleyin ve/veya "
                        "Content-Security-Policy: frame-ancestors 'none' uygulayin.",
            cwe="CWE-1021", references=[
                "https://owasp.org/www-community/attacks/Clickjacking"])]

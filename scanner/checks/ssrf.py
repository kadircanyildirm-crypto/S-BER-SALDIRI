"""
scanner/checks/ssrf.py - GERCEK SSRF (Server-Side Request Forgery) tespiti.

Yontem:
  - Kor (blind) SSRF: URL-benzeri parametrelere kendi OOB dinleyicimizin
    benzersiz adresini verdirir. Hedef sunucu bu adrese istek atarsa
    (dinleyici token'i kaydeder) SSRF dogrulanir.
  - Yansiyan (in-band) SSRF: dinleyicimiz govdede benzersiz bir isaretci
    dondurur; bu isaretci hedefin cevabinda gorunurse yansiyan SSRF dogrulanir.

OOB dinleyici yoksa bu kontrol atlanir (guvenilir bir kanit uretemeyecegi icin).
"""
from __future__ import annotations

import re
import time
from typing import List

from ..models import Finding, InjectionPoint
from .base import Check, ScanContext
from .util import curl_repro, unique_marker

REMEDIATION = (
    "Cikis URL'lerini allow-list ile sinirlayin; ic IP araliklarina (127.0.0.0/8, "
    "169.254.169.254, 10/8, 172.16/12, 192.168/16) istegi engelleyin. Sema'yi "
    "yalnizca http/https ile kisitlayin, yonlendirmeleri takip etmeyin ve mumkunse "
    "ayri, kisitli bir cikis proxy'si kullanin."
)
REFS = ["https://owasp.org/Top10/A10_2021-Server-Side_Request_Forgery_%28SSRF%29/"]

HINT = re.compile(
    r"url|uri|link|src|dest|domain|host|feed|callback|webhook|proxy|fetch|"
    r"load|site|page|target|redirect|image|img|avatar|remote|next",
    re.IGNORECASE)


class SsrfCheck(Check):
    id = "ssrf"
    name = "SSRF"

    def run(self, ctx: ScanContext) -> List[Finding]:
        if ctx.oob is None:
            return []  # OOB dinleyici olmadan guvenilir tespit yapilamaz
        findings: List[Finding] = []
        for ip in ctx.injection_points:
            if not HINT.search(ip.param):
                continue
            f = self._test_point(ctx, ip)
            if f:
                findings.append(f)
        return findings

    def _test_point(self, ctx: ScanContext, ip: InjectionPoint):
        oob = ctx.oob
        token = unique_marker("ssrf")
        probe_url = oob.url_for(token)  # type: ignore[attr-defined]
        try:
            r = ctx.client.send_injection(ip, probe_url)
        except Exception:  # noqa: BLE001
            return None

        # In-band: dinleyici isaretci govdeyi cevaba yansimis olabilir.
        marker = oob.marker_for(token)  # type: ignore[attr-defined]
        in_band = marker in r.text

        # Kor: hedef, dinleyicimize gercekten istek atti mi? (kisa bekleme)
        hit = oob.was_hit(token)  # type: ignore[attr-defined]
        if not hit:
            time.sleep(0.6)
            hit = oob.was_hit(token)  # type: ignore[attr-defined]

        if hit or in_band:
            how = []
            if hit:
                how.append("sunucu OOB dinleyiciye istek atti (kor SSRF)")
            if in_band:
                how.append("dinleyici cevabi hedefin yanitinda yansidi (in-band)")
            return Finding(
                check_id=self.id, title="SSRF (Server-Side Request Forgery)",
                severity="High", confidence="Kesin", url=ip.url, method=ip.method,
                param=ip.param,
                evidence="'{p}' parametresine verilen OOB adresi icin: {how}."
                         .format(p=ip.param, how="; ".join(how)),
                detail="Sunucu, kullanici kontrollu bir URL'yi kendisi cekiyor; "
                       "saldirgan ic aglara/metadata servislerine erisebilir.",
                remediation=REMEDIATION, cwe="CWE-918", references=REFS,
                repro=curl_repro(ip, probe_url),
            )

        # Bulut metadata servisi in-band olarak cekilebiliyor mu? (169.254.169.254)
        meta_url = "http://169.254.169.254/latest/meta-data/"
        try:
            rm = ctx.client.send_injection(ip, meta_url)
            if re.search(r"ami-id|instance-id|security-credentials|"
                         r"iam/|placement/|hostname", rm.text):
                return Finding(
                    check_id=self.id, title="SSRF -> Bulut Metadata Servisi",
                    severity="Critical", confidence="Kesin", url=ip.url,
                    method=ip.method, param=ip.param,
                    evidence="'{p}' ile 169.254.169.254 metadata servisi cekildi; "
                             "cevapta metadata anahtarlari gorundu.".format(p=ip.param),
                    detail="Sunucu, bulut metadata servisine erisebiliyor; bu genelde "
                           "gecici IAM kimlik bilgilerinin calinmasina ve bulut hesabi "
                           "ele gecirmeye yol acar.",
                    remediation=REMEDIATION + " Ayrica IMDSv2 zorunlu kilin ve "
                                "169.254.169.254'e cikisi engelleyin.",
                    cwe="CWE-918", references=REFS,
                    repro=curl_repro(ip, meta_url))
        except Exception:  # noqa: BLE001
            pass
        return None

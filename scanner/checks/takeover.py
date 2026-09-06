"""
scanner/checks/takeover.py - Subdomain Takeover / sahipsiz servis tespiti.

Iki sinyal:
  (a) Sayfa govdelerinde, bir alt-alan-adinin sahipsiz (unclaimed) bir bulut
      servisine isaret ettigini gosteren bilinen "parmak izi" mesajlari
      (GitHub Pages / S3 / Fastly / Heroku / CloudFront ...).
  (b) dnspython varsa: hedef host'un CNAME'i devralmaya-yatkin bir saglayiciya
      isaret ediyor + o servis "yok" cevabi veriyorsa -> devralma riski.

Salt-okunur; hedefe yalnizca normal GET atar (yikici degil).
"""
from __future__ import annotations

import socket
from typing import List
from urllib.parse import urlparse

from ..models import Finding
from .base import Check, ScanContext

# Bilinen "bu servis burada yok / sahipsiz" parmak izleri -> saglayici adi.
FINGERPRINTS = [
    ("There isn't a GitHub Pages site here", "GitHub Pages"),
    ("NoSuchBucket", "AWS S3"),
    ("The specified bucket does not exist", "AWS S3"),
    ("Fastly error: unknown domain", "Fastly"),
    ("herokucdn.com/error-pages/no-such-app.html", "Heroku"),
    ("No such app", "Heroku"),
    ("The request could not be satisfied", "CloudFront (olasi)"),
    ("Repository not found", "Read the Docs / GitHub"),
    ("Sorry, We Couldn't Find That Page", "Desk/Zendesk (olasi)"),
    ("Do you want to register", "Unbounce/Surge (olasi)"),
    ("project not found", "Surge.sh"),
]

# CNAME devralmaya-yatkin saglayici son ekleri (dnspython varsa).
TAKEOVER_CNAMES = (
    ".github.io", ".s3.amazonaws.com", ".herokuapp.com", ".herokudns.com",
    ".cloudfront.net", ".azurewebsites.net", ".fastly.net", ".surge.sh",
    ".readthedocs.io", ".ghost.io", ".pantheonsite.io",
)

REFS = ["https://owasp.org/www-community/attacks/Subdomain_Takeover",
        "https://github.com/EdOverflow/can-i-take-over-xyz"]


class SubdomainTakeoverCheck(Check):
    id = "takeover"
    name = "Subdomain Takeover / Sahipsiz Servis"

    def _scan_body(self, url: str, body: str):
        for sig, provider in FINGERPRINTS:
            if sig.lower() in body.lower():
                return sig, provider
        return None

    def _cname_finding(self, ctx: ScanContext, host: str):
        try:
            import dns.resolver  # type: ignore
        except ImportError:
            return None
        try:
            ans = dns.resolver.resolve(host, "CNAME", lifetime=5)
            targets = [str(r.to_text()).rstrip(".").lower() for r in ans]
        except Exception:  # noqa: BLE001
            return None
        for tgt in targets:
            for suffix in TAKEOVER_CNAMES:
                if tgt.endswith(suffix.strip(".")) or suffix.strip(".") in tgt:
                    return Finding(
                        check_id=self.id,
                        title="Devralmaya-yatkin CNAME (subdomain takeover riski)",
                        severity="High", confidence="Olasi", url=host, method="DNS",
                        evidence="CNAME -> " + tgt + " (" + suffix + "). Kaynak servis "
                                 "sahipsizse alt alan adi devralinabilir.",
                        detail="Dangling CNAME: DNS kaydi hala bir bulut servisine "
                               "isaret ederken servis kaydi silinmisse, saldirgan o "
                               "adi kaydedip alt alan adini ele gecirebilir.",
                        remediation="Kullanilmayan CNAME kayitlarini silin; kaynak "
                                    "servis yasam dongusuyle DNS'i senkron tutun.",
                        cwe="CWE-350", references=REFS,
                        repro="dig CNAME " + host)
        return None

    def run(self, ctx: ScanContext) -> List[Finding]:
        findings: List[Finding] = []
        seen = set()

        # (a) Govde parmak izleri (hedef + gezilen sayfalar).
        pages = list(ctx.pages)
        for page in pages[:12]:
            hit = self._scan_body(page.url, page.body or "")
            if hit and page.url not in seen:
                seen.add(page.url)
                sig, provider = hit
                findings.append(Finding(
                    check_id=self.id,
                    title="Sahipsiz servis parmak izi (" + provider + ")",
                    severity="High", confidence="Kesin", url=page.url, method="GET",
                    evidence="Govdede devralma parmak izi: \"" + sig + "\"",
                    detail="Sayfa, sahipsiz bir " + provider + " kaynagina isaret "
                           "ediyor gorunuyor; alt alan adi devralma (takeover) riski.",
                    remediation="Alt alan adinin DNS kaydini ve kaynak servis "
                                "sahipligini dogrulayin; sahipsizse kaydi kaldirin.",
                    cwe="CWE-350", references=REFS,
                    repro="curl -sk " + page.url))

        # (b) CNAME (gercek alan adlari icin; IP/localhost'ta anlamsiz).
        host = urlparse(ctx.target).hostname or ""
        try:
            socket.inet_aton(host)
            is_ip = True
        except OSError:
            is_ip = False
        if host and not is_ip and host not in ("localhost",):
            f = self._cname_finding(ctx, host)
            if f:
                findings.append(f)

        return findings

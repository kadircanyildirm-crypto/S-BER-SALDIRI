"""
scanner/checks/tls.py - Tasima katmani (TLS/HTTPS) kontrolleri.

- Hedef HTTP ise: sifrelenmemis tasima uyarisi.
- Hedef HTTPS ise: sertifika gecerlilik suresi, TLS protokol surumu.
Salt-okunur; yalnizca hedef host'a tek bir TLS el sikismasi yapar.
"""
from __future__ import annotations

import socket
import ssl
from datetime import datetime, timezone
from typing import List
from urllib.parse import urlparse

from ..models import Finding
from .base import Check, ScanContext


class TlsCheck(Check):
    id = "tls"
    name = "TLS / HTTPS"

    def run(self, ctx: ScanContext) -> List[Finding]:
        p = urlparse(ctx.target)
        host = p.hostname or ""
        findings: List[Finding] = []

        if p.scheme == "http":
            findings.append(Finding(
                check_id=self.id, title="Sifrelenmemis tasima (HTTP)",
                severity="Medium", confidence="Kesin", url=ctx.target,
                evidence="Hedef HTTPS yerine HTTP kullaniyor.",
                detail="Trafik sifrelenmedigi icin araya girme (MITM) ile veri "
                       "okunabilir/degistirilebilir.",
                remediation="HTTPS'e gecin, HTTP'yi HTTPS'e yonlendirin ve HSTS uygulayin.",
                cwe="CWE-319", references=[],
            ))
            return findings

        port = p.port or 443
        try:
            findings.extend(self._inspect_cert(host, port, ctx.target))
        except Exception as exc:  # noqa: BLE001
            findings.append(Finding(
                check_id=self.id, title="TLS incelenemedi",
                severity="Info", confidence="Olasi", url=ctx.target,
                evidence="TLS baglantisi/sertifika okunamadi: " + str(exc)[:80],
                detail="Sertifika dogrulama sirasinda hata olustu.",
                remediation="Sertifika zincirini ve gecerliligini kontrol edin.",
                cwe="", references=[],
            ))
        return findings

    def _inspect_cert(self, host: str, port: int, target: str) -> List[Finding]:
        findings: List[Finding] = []
        ctx_ssl = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=10) as sock:
            with ctx_ssl.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                version = ssock.version()
        # Protokol surumu
        if version in ("TLSv1", "TLSv1.1", "SSLv3", "SSLv2"):
            findings.append(Finding(
                check_id=self.id, title="Eski TLS surumu: " + str(version),
                severity="Medium", confidence="Kesin", url=target,
                evidence="Baglanti " + str(version) + " ile kuruldu.",
                detail="Eski TLS surumleri zayif kabul edilir.",
                remediation="TLS 1.2+ zorunlu kilin, eski surumleri kapatin.",
                cwe="CWE-327", references=[],
            ))
        # Gecerlilik suresi
        not_after = cert.get("notAfter")
        if not_after:
            expires = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(
                tzinfo=timezone.utc)
            days = (expires - datetime.now(timezone.utc)).days
            if days < 0:
                findings.append(self._cert_finding(
                    target, "Sertifika suresi dolmus",
                    "Sertifika " + str(-days) + " gun once doldu.", "High"))
            elif days < 15:
                findings.append(self._cert_finding(
                    target, "Sertifika suresi dolmak uzere",
                    "Sertifikanin bitmesine " + str(days) + " gun kaldi.", "Low"))
        return findings

    def _cert_finding(self, target, title, evidence, sev) -> Finding:
        return Finding(
            check_id=self.id, title=title, severity=sev, confidence="Kesin",
            url=target, evidence=evidence,
            detail="Gecersiz/suresi dolmus sertifika, kullanicilarda guven uyarilarina "
                   "ve MITM riskine yol acar.",
            remediation="Sertifikayi yenileyin ve otomatik yenileme kurun (ornek: ACME).",
            cwe="CWE-295", references=[],
        )

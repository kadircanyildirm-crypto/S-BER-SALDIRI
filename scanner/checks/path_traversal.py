"""
scanner/checks/path_traversal.py - GERCEK Path Traversal (LFI) tespiti.

Bilinen sistem dosyalarina '../' zincirleriyle ulasmayi dener ve cevapta o
dosyalara ait imzalari (ornek: 'root:x:0:0' veya win.ini icerigi) arar.
Salt-okunur; hicbir dosya degistirmez.
"""
from __future__ import annotations

import re
from typing import List

from ..models import Finding, InjectionPoint
from .base import Check, ScanContext
from .util import curl_repro

REMEDIATION = (
    "Dosya adlarini allow-list ile sinirlayin; kullanicidan gelen yolu dogrudan "
    "kullanmayin. Gercek yolu cozup (realpath/canonical) izin verilen kok dizin "
    "icinde kaldigini dogrulayin, '..' ve mutlak yollari reddedin."
)
REFS = [
    "https://owasp.org/www-community/attacks/Path_Traversal",
    "https://cheatsheetseries.owasp.org/cheatsheets/Injection_Prevention_Cheat_Sheet.html",
]

# (payload, cevapta aranan imza regex'i)
PROBES = [
    ("../../../../../../etc/passwd", r"root:.*:0:0:"),
    ("....//....//....//....//etc/passwd", r"root:.*:0:0:"),
    ("../../../../../../etc/hosts", r"127\.0\.0\.1\s+localhost"),
    ("..\\..\\..\\..\\..\\..\\windows\\win.ini", r"\[extensions\]|\[fonts\]|for 16-bit app support"),
    ("/etc/passwd", r"root:.*:0:0:"),
]


class PathTraversalCheck(Check):
    id = "lfi"
    name = "Path Traversal / LFI"

    # Sadece dosya-benzeri parametreleri hedefle (gurultuyu azalt).
    HINT = re.compile(r"file|path|page|doc|template|include|dir|folder|name|load|read",
                      re.IGNORECASE)

    def run(self, ctx: ScanContext) -> List[Finding]:
        findings: List[Finding] = []
        for ip in ctx.injection_points:
            # Ipucu iceren parametreler ONCE; digerleri de denenir ama kisa liste.
            f = self._test_point(ctx, ip)
            if f:
                findings.append(f)
        return findings

    def _test_point(self, ctx: ScanContext, ip: InjectionPoint):
        client = ctx.client
        hinted = bool(self.HINT.search(ip.param))
        probes = PROBES if hinted else PROBES[:2]  # ipucu yoksa daha az dene
        for payload, sig in probes:
            try:
                r = client.send_injection(ip, payload)
            except Exception:  # noqa: BLE001
                continue
            if re.search(sig, r.text, re.IGNORECASE):
                return Finding(
                    check_id=self.id, title="Path Traversal / Local File Inclusion",
                    severity="High", confidence="Kesin", url=ip.url,
                    method=ip.method, param=ip.param,
                    evidence="'{p}' ile sistem dosyasi icerigi cevaba dustu (imza "
                             "eslesti).".format(p=payload),
                    detail="Uygulama, kullanici kontrollu yolu dogrulamadan dosya "
                           "okuyor; saldirgan sunucudaki dosyalara erisebilir.",
                    remediation=REMEDIATION, cwe="CWE-22", references=REFS,
                    repro=curl_repro(ip, payload),
                )
        return None

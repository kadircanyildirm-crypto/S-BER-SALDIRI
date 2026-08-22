"""
scanner/checks/command_injection.py - GERCEK OS Command Injection tespiti.

Ana yontem zaman-temelli (guvenilir, yikici-degil): enjekte edilen 'sleep'
benzeri komut olculebilir bir gecikme yaratirsa ve 0 saniyelik kontrol hizli
donerse, komut sunucuda calisiyor demektir. Hem Unix hem Windows payload'lari
denenir. Ikincil olarak, benzersiz bir isaretci echo'lanip yansiyorsa (daha
dusuk guven) rapor edilir.
"""
from __future__ import annotations

from typing import List

from ..models import Finding, InjectionPoint
from .base import Check, ScanContext
from .util import curl_repro, unique_marker

REMEDIATION = (
    "Kullanici girdisini asla shell'e gecirmeyin. shell=True kullanmayin; komutu "
    "arguman listesi olarak calistirin (execve). Mumkunse harici komut yerine dil "
    "kutuphanesi kullanin. Girdiyi kati allow-list ile dogrulayin."
)
REFS = [
    "https://owasp.org/www-community/attacks/Command_Injection",
    "https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html",
]

# (etiket, ayirici+komut sablonu). {S}=saniye.
TIME_PAYLOADS = [
    ("unix ;", "; sleep {S}"),
    ("unix &", "& sleep {S}"),
    ("unix |", "| sleep {S}"),
    ("unix $()", "$(sleep {S})"),
    ("unix ``", "`sleep {S}`"),
    ("win &", "& ping -n {P} 127.0.0.1"),
    ("win |", "| ping -n {P} 127.0.0.1"),
    ("win &&", "&& timeout /t {S}"),
]


class CommandInjectionCheck(Check):
    id = "cmdi"
    name = "OS Command Injection"

    def __init__(self, sleep_seconds: int = 5) -> None:
        self.sleep = sleep_seconds

    def run(self, ctx: ScanContext) -> List[Finding]:
        findings: List[Finding] = []
        for ip in ctx.injection_points:
            f = self._test_point(ctx, ip)
            if f:
                findings.append(f)
        return findings

    def _test_point(self, ctx: ScanContext, ip: InjectionPoint):
        client = ctx.client
        try:
            base = client.baseline(ip)
        except Exception:  # noqa: BLE001
            return None
        base_delay = base.elapsed
        prefix = ip.params.get(ip.param, "")

        # --- Zaman-temelli (Kesin) ---
        for label, tmpl in TIME_PAYLOADS:
            value = prefix + tmpl.format(S=self.sleep, P=self.sleep + 1)
            try:
                r = client.send_injection(ip, value)
            except Exception:  # noqa: BLE001
                continue
            if r.elapsed >= self.sleep * 0.8 and base_delay < self.sleep * 0.5:
                control = prefix + tmpl.format(S=0, P=1)
                try:
                    rc = client.send_injection(ip, control)
                    fast = rc.elapsed < self.sleep * 0.5
                except Exception:  # noqa: BLE001
                    fast = True
                if fast:
                    return self._finding(
                        ip, "Critical", "Kesin",
                        "Enjekte edilen gecikme komutu ({lbl}) cevabi {t:.1f}s "
                        "surdurdu (taban {b:.1f}s); kontrol hizli dondu.".format(
                            lbl=label, t=r.elapsed, b=base_delay), value)

        # --- Isaretci echo (Olasi) ---
        marker = unique_marker("ci")
        for sep in ("; echo ", "& echo ", "| echo ", "&& echo "):
            value = prefix + sep + marker
            try:
                r = client.send_injection(ip, value)
            except Exception:  # noqa: BLE001
                continue
            # Isaretci ciktida var ve 'echo' kelimesi isaretcinin hemen onunde
            # DEGILSE, shell echo'yu yorumlayip yalnizca isaretciyi basmis olabilir.
            if marker in r.text and ("echo " + marker) not in r.text:
                return self._finding(
                    ip, "High", "Olasi",
                    "Enjekte edilen 'echo {m}' ciktisi cevapta belirdi; 'echo' "
                    "kelimesi gorunmuyor (komut yorumlanmis olabilir).".format(m=marker),
                    value)
        return None

    def _finding(self, ip, severity, confidence, evidence, value) -> Finding:
        return Finding(
            check_id=self.id, title="OS Command Injection", severity=severity,
            confidence=confidence, url=ip.url, method=ip.method, param=ip.param,
            evidence=evidence,
            detail="Girdi isletim sistemi komutuna katiliyor; saldirgan sunucuda "
                   "keyfi komut calistirabilir (RCE).",
            remediation=REMEDIATION, cwe="CWE-78", references=REFS,
            repro=curl_repro(ip, value),
        )

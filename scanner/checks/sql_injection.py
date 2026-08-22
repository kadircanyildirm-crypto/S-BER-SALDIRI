"""
scanner/checks/sql_injection.py - GERCEK SQL Injection tespiti.

Uc bagimsiz teknik (yikici degil):
  1) Hata-temelli : ' ve " enjekte edip taban cevapta olmayan SQL hatalarini arar.
  2) Boolean-temelli: TRUE ve FALSE kosullarinin cevaplarini karsilastirir.
  3) Zaman-temelli : SLEEP/pg_sleep/WAITFOR ile olculebilir gecikme yaratir.

Hicbir payload veri SILMEZ/DEGISTIRMEZ (DROP/DELETE/UPDATE kullanilmaz).
"""
from __future__ import annotations

from typing import List

from ..models import Finding, InjectionPoint
from .base import Check, ScanContext
from .util import curl_repro, new_sql_errors, similarity

REMEDIATION = (
    "Parametreli sorgular (prepared statements) / ORM kullanin; kullanici girdisini "
    "asla string olarak sorguya eklemeyin. Girdiyi tip ve bicim olarak dogrulayin, "
    "en az yetkili veritabani kullanicisi ile calisin ve hata mesajlarini kullaniciya "
    "gostermeyin."
)
REFS = [
    "https://owasp.org/Top10/A03_2021-Injection/",
    "https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html",
]

# (etiket, payload) - gecikme yaratan yikici-olmayan payload'lar. {S}=saniye.
TIME_PAYLOADS = [
    ("MySQL", "' OR SLEEP({S})-- -"),
    ("MySQL", "\" OR SLEEP({S})-- -"),
    ("MySQL-num", " OR SLEEP({S})-- -"),
    ("PostgreSQL", "' OR pg_sleep({S})-- -"),
    ("PostgreSQL", "'; SELECT pg_sleep({S})-- -"),
    ("MSSQL", "'; WAITFOR DELAY '0:0:{S}'-- -"),
    ("MSSQL", "1); WAITFOR DELAY '0:0:{S}'-- -"),
]


class SqlInjectionCheck(Check):
    id = "sqli"
    name = "SQL Injection"

    def __init__(self, sleep_seconds: int = 5) -> None:
        self.sleep = sleep_seconds

    def run(self, ctx: ScanContext) -> List[Finding]:
        findings: List[Finding] = []
        for ip in ctx.injection_points:
            f = self._test_point(ctx, ip)
            if f:
                findings.append(f)
        return findings

    def _finding(self, ip, severity, confidence, title, evidence, value) -> Finding:
        return Finding(
            check_id=self.id, title=title, severity=severity, confidence=confidence,
            url=ip.url, method=ip.method, param=ip.param, evidence=evidence,
            detail="Parametre, SQL sorgusuna guvensiz sekilde katiliyor; saldirgan "
                   "sorgu mantigini degistirip veri okuyabilir/atlatma yapabilir.",
            remediation=REMEDIATION, cwe="CWE-89", references=REFS,
            repro=curl_repro(ip, value),
        )

    def _test_point(self, ctx: ScanContext, ip: InjectionPoint):
        client = ctx.client
        try:
            base = client.baseline(ip)
        except Exception:  # noqa: BLE001
            return None

        # --- 1) Hata-temelli ---
        for payload in ("'", "\"", "')", "';"):
            try:
                r = client.send_injection(ip, ip.params[ip.param] + payload)
            except Exception:  # noqa: BLE001
                continue
            errs = new_sql_errors(base.text, r.text)
            if errs:
                return self._finding(
                    ip, "High", "Kesin", "SQL Injection (hata-temelli)",
                    "Enjekte edilen " + repr(payload) + " sonrasi SQL hatasi belirdi: "
                    + errs[0][:80], ip.params[ip.param] + payload)

        # --- 2) Boolean-temelli ---
        true_p = ip.params[ip.param] + "' AND '1'='1"
        false_p = ip.params[ip.param] + "' AND '1'='2"
        try:
            r_true = client.send_injection(ip, true_p)
            r_false = client.send_injection(ip, false_p)
        except Exception:  # noqa: BLE001
            r_true = r_false = None
        if r_true and r_false:
            sim_tb = similarity(r_true.text, base.text)
            sim_fb = similarity(r_false.text, base.text)
            sim_tf = similarity(r_true.text, r_false.text)
            # TRUE tabana benzer, FALSE farkli, TRUE!=FALSE -> guclu isaret.
            if sim_tb > 0.95 and sim_tf < 0.90 and sim_fb < 0.95:
                return self._finding(
                    ip, "High", "Olasi", "SQL Injection (boolean-temelli)",
                    "TRUE kosulu tabana benziyor (oran={:.2f}), FALSE farkli "
                    "(oran={:.2f}); sorgu mantigi girdiyle degisiyor.".format(
                        sim_tb, sim_tf), true_p)

        # --- 3) Zaman-temelli ---
        # Once gurultuyu olcmek icin taban gecikmeyi bilelim.
        base_delay = base.elapsed
        prefix = ip.params[ip.param]  # zaman payload'unu taban degerin sonuna ekle

        def build(tmpl: str, label: str, seconds: int) -> str:
            body = tmpl.format(S=seconds)
            # Sayisal baglamda taban degeri onune eklemeyiz.
            return body if label.endswith("num") else prefix + body

        for label, tmpl in TIME_PAYLOADS:
            value = build(tmpl, label, self.sleep)
            try:
                r = client.send_injection(ip, value)
            except Exception:  # noqa: BLE001
                continue
            if r.elapsed >= self.sleep * 0.8 and base_delay < self.sleep * 0.5:
                # Dogrulama: AYNI payload'un 0 saniyelik hali hizli donmeli.
                control = build(tmpl, label, 0)
                try:
                    rc = client.send_injection(ip, control)
                    fast = rc.elapsed < self.sleep * 0.5
                except Exception:  # noqa: BLE001
                    fast = True
                if fast:
                    return self._finding(
                        ip, "Critical", "Kesin",
                        "SQL Injection (zaman-temelli, " + label + ")",
                        "Gecikmeli payload cevabi {:.1f}s surdu (taban {:.1f}s); "
                        "kontrol (0s) hizli dondu.".format(r.elapsed, base_delay),
                        value)
        return None

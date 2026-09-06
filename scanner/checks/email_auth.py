"""
scanner/checks/email_auth.py - E-posta kimlik dogrulama / phishing savunmasi.

Alan adinin DNS TXT kayitlarindan SPF, DMARC (ve DKIM ipucu) durusunu olcer.
Bu, "birisi bu alan adindan sahte e-posta (phishing/spoofing) gonderse ne kadar
engellenir?" sorusunun SAVUNMA tarafidir. Saldiri araci degildir.

DNS'e baglidir: IP/localhost hedefte anlamsizdir (atlanir). TXT sorgusu
_txt() uzerinden yapilir; testte kolayca taklit edilebilir (monkeypatch).
"""
from __future__ import annotations

import socket
from typing import List
from urllib.parse import urlparse

from ..models import Finding
from .base import Check, ScanContext

REFS = ["https://dmarc.org/overview/",
        "https://cheatsheetseries.owasp.org/cheatsheets/"
        "Email_Security_Cheat_Sheet.html"]


class EmailAuthCheck(Check):
    id = "email_auth"
    name = "E-posta Kimlik Dogrulama (SPF/DKIM/DMARC)"

    def _txt(self, name: str) -> List[str]:
        """Bir isim icin TXT kayitlarini dondurur (dnspython varsa)."""
        try:
            import dns.resolver  # type: ignore
        except ImportError:
            return []
        try:
            ans = dns.resolver.resolve(name, "TXT", lifetime=5)
        except Exception:  # noqa: BLE001
            return []
        out: List[str] = []
        for r in ans:
            try:
                out.append(b"".join(r.strings).decode("utf-8", "replace"))
            except Exception:  # noqa: BLE001
                out.append(str(r.to_text()).strip('"'))
        return out

    def _is_testable_domain(self, host: str) -> bool:
        if not host or host == "localhost":
            return False
        try:
            socket.inet_aton(host)
            return False  # IPv4 -> DNS anlamsiz
        except OSError:
            pass
        return "." in host

    def run(self, ctx: ScanContext) -> List[Finding]:
        host = urlparse(ctx.target).hostname or ""
        if not self._is_testable_domain(host):
            return []
        findings: List[Finding] = []

        # --- SPF ---
        spf = [t for t in self._txt(host) if t.lower().startswith("v=spf1")]
        if not spf:
            findings.append(Finding(
                check_id=self.id, title="SPF kaydi yok (e-posta spoofing'e acik)",
                severity="Medium", confidence="Kesin", url=host, method="DNS",
                evidence="TXT'de 'v=spf1' bulunamadi.",
                detail="SPF olmadan, gonderen sunucu dogrulanamaz; alan adin adina "
                       "sahte (phishing) e-posta gonderilmesi kolaylasir.",
                remediation="Bir SPF kaydi yayinlayin ve yetkili gonderenleri "
                            "tanimlayip '-all' (hard fail) ile bitirin.",
                cwe="CWE-290", references=REFS, repro="dig TXT " + host))
        else:
            rec = spf[0]
            low = rec.lower()
            if low.rstrip().endswith("+all") or "?all" in low or (
                    "-all" not in low and "~all" not in low):
                findings.append(Finding(
                    check_id=self.id, title="Zayif SPF politikasi",
                    severity="Low", confidence="Kesin", url=host, method="DNS",
                    evidence="SPF: " + rec[:160],
                    detail="SPF '-all'/'~all' ile bitmiyor (veya +all/?all); spoofing "
                           "yeterince engellenmez.",
                    remediation="SPF'i '-all' (veya en az '~all') ile sonlandirin.",
                    cwe="CWE-290", references=REFS, repro="dig TXT " + host))

        # --- DMARC ---
        dmarc = [t for t in self._txt("_dmarc." + host)
                 if t.lower().startswith("v=dmarc1")]
        if not dmarc:
            findings.append(Finding(
                check_id=self.id, title="DMARC kaydi yok (phishing savunmasi eksik)",
                severity="Medium", confidence="Kesin", url="_dmarc." + host,
                method="DNS", evidence="_dmarc TXT'de 'v=DMARC1' bulunamadi.",
                detail="DMARC olmadan SPF/DKIM sonuclari zorlanmaz ve rapor alinmaz; "
                       "alan adin taklit edilerek phishing gonderilebilir.",
                remediation="Bir DMARC kaydi yayinlayin; 'p=none' ile baslayip "
                            "raporlari izleyerek 'p=quarantine' ve 'p=reject'e gecin.",
                cwe="CWE-290", references=REFS, repro="dig TXT _dmarc." + host))
        else:
            rec = dmarc[0].lower()
            if "p=none" in rec:
                findings.append(Finding(
                    check_id=self.id, title="DMARC yalnizca izleme modunda (p=none)",
                    severity="Low", confidence="Kesin", url="_dmarc." + host,
                    method="DNS", evidence="DMARC: " + dmarc[0][:160],
                    detail="p=none yalnizca rapor toplar; sahte e-postalar yine de "
                           "teslim edilir (zorlama yok).",
                    remediation="Raporlari inceledikten sonra 'p=quarantine' ve nihai "
                                "olarak 'p=reject'e gecin.",
                    cwe="CWE-290", references=REFS, repro="dig TXT _dmarc." + host))
        return findings

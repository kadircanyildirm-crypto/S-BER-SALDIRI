"""
scanner/checks/cve_assess.py - Servis/surum -> bilinen CVE degerlendirmesi.

Yaniti okur (Server, X-Powered-By, X-AspNet-Version, generator meta) ve tespit
edilen urun/surumu YEREL bir bilinen-zafiyet haritasiyla eslestirir. Yalnizca
DEGERLENDIRME/raporlama yapar; hicbir exploit calistirmaz (yikici degil).

Amac: "hangi bilesende bilinen bir acik olabilir?" sorusuna, guvenli sekilde,
kanit + CVE + duzeltme onerisiyle cevap vermek.
"""
from __future__ import annotations

import re
from typing import List, Tuple

from ..models import Finding, Page
from .base import Check, ScanContext

# (regex, cwe/cve etiketi, baslik, ciddiyet, aciklama)
# Surum eslesmesi bilerek muhafazakar (prefix/exact) tutuldu; yanlis pozitif azdir.
SIGNATURES: List[Tuple[re.Pattern, str, str, str, str]] = [
    (re.compile(r"Apache/2\.4\.(49|50)\b", re.I), "CVE-2021-41773 / CVE-2021-42013",
     "Apache HTTPD 2.4.49/2.4.50 - Path Traversal -> RCE", "High",
     "Bu surumlerde path traversal ve (mod_cgi acikken) uzaktan kod calistirma "
     "acigi bilinir."),
    (re.compile(r"Apache/2\.2\.", re.I), "EOL", "Apache HTTPD 2.2.x (destek disi)",
     "Medium", "2.2 serisi yasam sonu; birikmis birden cok bilinen acik icerir."),
    (re.compile(r"Microsoft-IIS/6\.0", re.I), "CVE-2017-7269",
     "IIS 6.0 - WebDAV ScStoragePathFromUrl RCE", "High",
     "IIS 6.0 WebDAV'da uzaktan kod calistirma acigi bilinir."),
    (re.compile(r"nginx/1\.(?:[0-9]|1[0-6])\.", re.I), "EOL/eski",
     "nginx eski surum (< 1.17)", "Low",
     "Eski nginx surumu; birden cok bilinen duzeltme sonrasi cikmis."),
    (re.compile(r"PHP/5\.", re.I), "EOL", "PHP 5.x (destek disi)", "Medium",
     "PHP 5 yasam sonu; guvenlik yamasi almiyor, cok sayida bilinen acik var."),
    (re.compile(r"PHP/7\.[0-3]\b", re.I), "EOL", "PHP 7.0-7.3 (destek disi)",
     "Medium", "Bu PHP surumleri yasam sonu; guvenlik yamasi almiyor."),
    (re.compile(r"OpenSSL/1\.0\.", re.I), "EOL", "OpenSSL 1.0.x (destek disi)",
     "Medium", "OpenSSL 1.0 serisi destek disi; Heartbleed sonrasi da birden cok "
     "acik icerir."),
    (re.compile(r"OpenSSH_(?:[0-6]\.|7\.[0-6])", re.I), "CVE-2018-15473",
     "OpenSSH < 7.7 - kullanici adi enumerasyonu", "Low",
     "Eski OpenSSH surumlerinde gecerli kullanici adlari zamanlama/farkli cevapla "
     "sorgulanabilir."),
    (re.compile(r"jQuery[ /]v?1\.(?:[0-9]|1[0-1])\.", re.I), "CVE-2015-9251",
     "jQuery < 1.12 - XSS (cross-site scripting)", "Medium",
     "Eski jQuery surumleri cros-domain ajax/HTML ayristirmada XSS'e acik."),
    (re.compile(r"WordPress\s*([0-4]\.)", re.I), "EOL/eski",
     "WordPress eski ana surum", "Medium",
     "Cok eski WordPress cekirdegi; bilinen cok sayida acik + eklenti riski."),
]

REFS = ["https://nvd.nist.gov/", "https://owasp.org/Top10/A06_2021-"
        "Vulnerable_and_Outdated_Components/"]

GENERATOR = re.compile(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']'
                       r'([^"\']+)', re.I)


class CveAssessCheck(Check):
    id = "cve_assess"
    name = "Servis/Surum CVE Degerlendirmesi"

    def _tokens(self, ctx: ScanContext) -> List[Tuple[str, str, str]]:
        """(kaynak_etiketi, deger, url) uclulerini toplar."""
        out: List[Tuple[str, str, str]] = []
        for page in ctx.pages[:15]:
            low = {k.lower(): v for k, v in page.headers.items()}
            for hk in ("server", "x-powered-by", "x-aspnet-version",
                       "x-generator"):
                if hk in low and low[hk]:
                    out.append((hk, low[hk], page.url))
            m = GENERATOR.search(page.body or "")
            if m:
                out.append(("generator", m.group(1), page.url))
        return out

    def run(self, ctx: ScanContext) -> List[Finding]:
        findings: List[Finding] = []
        seen = set()
        for src, value, url in self._tokens(ctx):
            for rx, cve, title, sev, desc in SIGNATURES:
                if rx.search(value):
                    key = (title, url)
                    if key in seen:
                        continue
                    seen.add(key)
                    findings.append(Finding(
                        check_id=self.id,
                        title="Bilinen zafiyetli/eski bilesen: " + title,
                        severity=sev, confidence="Olasi", url=url, method="GET",
                        evidence="{s}: '{v}' -> {c}".format(s=src, v=value, c=cve),
                        detail=desc + " (Degerlendirme: surum imzasina dayali; "
                        "sömürü denenmemistir.)",
                        remediation="Bileseni guncel/desteklenen surume yukseltin; "
                                    "surum ifsa eden basliklari gizleyin.",
                        cwe="CWE-1035" if cve == "EOL" else "CWE-937",
                        references=REFS + ([("https://nvd.nist.gov/vuln/detail/" + cve)]
                                           if cve.startswith("CVE-") else []),
                        repro="curl -sI " + url + "  # bak: " + src))
        return findings

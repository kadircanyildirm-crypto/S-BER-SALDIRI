"""
scanner/checks/stored_xss.py - GERCEK Stored (kalici) XSS tespiti.

Bir girdi noktasina benzersiz, zararsiz bir isaretci-etiket enjekte eder,
ardindan AYRI bir istekte (sayfayi yeniden cekerek) bu etiketin KACIS
YAPILMADAN kalici olarak gorundugunu dogrular. Yansiyan (reflected) XSS'ten
farki: kanit, enjeksiyonu yapan istekte degil, sonraki bir istekte bulunur.

Yikici olmamak icin calisan <script> yerine var olmayan bir etiket
(<elabsx...>) kullanilir; yine de sink'in ciktiyi kacis yapmadigini kanitlar.
"""
from __future__ import annotations

from typing import List, Set

from ..models import Finding, InjectionPoint
from .base import Check, ScanContext
from .util import curl_repro, unique_marker

REMEDIATION = (
    "Kullanici verisini KAYDEDERKEN degil, GOSTERIRKEN baglama gore kodlayin "
    "(HTML-encode). Otomatik kacis yapan sablonlar ve Content-Security-Policy "
    "uygulayin; zengin metin gerekiyorsa guvenli bir sanitizer (allow-list) kullanin."
)
REFS = [
    "https://owasp.org/www-community/attacks/xss/",
    "https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html",
]


class StoredXssCheck(Check):
    id = "stored_xss"
    name = "Stored XSS"

    def run(self, ctx: ScanContext) -> List[Finding]:
        findings: List[Finding] = []
        # Kalicinin gorunebilecegi aday goruntuleme sayfalari.
        view_urls: List[str] = []
        seen: Set[str] = set()
        for u in [ctx.target] + [p.url for p in ctx.pages]:
            if u not in seen:
                seen.add(u)
                view_urls.append(u)
        view_urls = view_urls[:15]

        for ip in ctx.injection_points:
            f = self._test_point(ctx, ip, view_urls)
            if f:
                findings.append(f)
        return findings

    def _test_point(self, ctx: ScanContext, ip: InjectionPoint, view_urls):
        token = unique_marker("sx")
        raw_tag = "<elab{t}>".format(t=token)   # var olmayan, zararsiz etiket
        value = (ip.params.get(ip.param, "") + raw_tag)
        try:
            ctx.client.send_injection(ip, value)
        except Exception:  # noqa: BLE001
            return None

        # Enjeksiyon action'ini da goruntuleme listesine ekle.
        candidates = list(view_urls)
        if ip.url not in candidates:
            candidates.insert(0, ip.url)

        for url in candidates:
            try:
                r = ctx.client.get(url, allow_redirects=False)
            except Exception:  # noqa: BLE001
                continue
            if raw_tag in r.text:
                return Finding(
                    check_id=self.id, title="Stored XSS", severity="High",
                    confidence="Kesin", url=url, method="GET", param=ip.param,
                    evidence="'{p}' alanina enjekte edilen '{tag}' etiketi, sonraki "
                             "bir istekte {u} sayfasinda KACIS YAPILMADAN kalici "
                             "olarak gorundu.".format(p=ip.param, tag=raw_tag, u=url),
                    detail="Girdi kalici olarak saklanip kacis yapilmadan gosteriliyor; "
                           "sayfayi goren her kullanicinin tarayicisinda kod calisabilir.",
                    remediation=REMEDIATION, cwe="CWE-79", references=REFS,
                    repro="Enjekte: " + curl_repro(ip, value) + "  |  Sonra ac: " + url,
                )
        return None

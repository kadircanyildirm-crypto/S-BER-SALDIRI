"""
scanner/checks/access_control.py - Erisim kontrolu zafiyetleri.

- ForcedBrowsingCheck : kimlik dogrulamasiz erisilebilen yonetim/hassas ucler
  (authentication bypass / broken access control).
- IdorCheck : sayisal nesne kimliklerini degistirerek baskalarinin kaynagina
  erisim (privilege escalation / IDOR).
Salt-okunur; veri degistirmez.
"""
from __future__ import annotations

import re
from typing import List
from urllib.parse import urljoin, urlparse, urlunparse

from ..models import Finding, InjectionPoint
from .base import Check, ScanContext
from .util import similarity


class ForcedBrowsingCheck(Check):
    id = "forcedbrowse"
    name = "Forced Browsing / Yetkisiz Erisim"

    PATHS = [
        "/admin", "/admin/", "/administrator", "/dashboard", "/manage", "/manager",
        "/manager/html", "/console", "/api/admin", "/api/users", "/users",
        "/actuator", "/actuator/health", "/actuator/env", "/metrics", "/debug",
        "/config", "/settings", "/phpmyadmin", "/wp-admin/", "/swagger",
        "/swagger-ui", "/swagger-ui.html", "/api-docs", "/.well-known/",
    ]

    # Kimlik dogrulama KAPISI isaretleri: bir uc 200 dönse de bunlardan biri
    # varsa "korumasiz ifsa" DEGILDIR (login/parola/TOTP kapisi). ASGI/uvicorn
    # gibi kucuk-harf baslikli sunucularda Content-Type ile ayirt edilemedigi
    # icin (yanlis pozitif kaynagi) bu ek pozitif-sinyal filtresi gerekir.
    _GATE_KEYS = ("totp", "one-time", "otp kod", "otp code", "authenticator",
                  "2fa", "iki adimli", "two-factor", "verification code",
                  "dogrulama kodu")

    def _is_auth_gate(self, r) -> bool:
        # HTTP kimlik dogrulama meydan okumasi.
        if r.headers.get("WWW-Authenticate"):
            return True
        low = (r.text or "").lower()
        # Parola alanli bir giris formu -> kapi.
        if 'type="password"' in low or "type='password'" in low:
            return True
        # Cok adimli giris (form + TOTP/OTP ipucu).
        if "form" in low and any(k in low for k in self._GATE_KEYS):
            return True
        return False

    def run(self, ctx: ScanContext) -> List[Finding]:
        p = urlparse(ctx.target)
        root = urlunparse((p.scheme, p.netloc, "", "", "", ""))
        # Var olmayan bir yol icin "yok" cevabinin nasil gorundugunu ogren.
        try:
            miss = ctx.client.get(urljoin(root + "/", "elab_yok_" + "zzq12x"),
                                  allow_redirects=False)
        except Exception:  # noqa: BLE001
            return []
        # Ana sayfa (SPA kabugu) — SPA'lar her rotaya ayni index.html'i doner;
        # bunlari "erisilebilir hassas uc" saymamak icin karsilastirma referansi.
        try:
            home = ctx.client.get(ctx.target, allow_redirects=False)
            home_body = home.text
        except Exception:  # noqa: BLE001
            home_body = ""
        findings: List[Finding] = []
        for path in self.PATHS:
            url = urljoin(root + "/", path.lstrip("/"))
            try:
                r = ctx.client.get(url, allow_redirects=False)
            except Exception:  # noqa: BLE001
                continue
            # SPA kabugu mu (ana sayfayla ayni)? Oyleyse gercek uc degil -> atla.
            if home_body and similarity(r.text, home_body) > 0.9:
                continue
            # Kimlik dogrulama KAPISI mi (login/parola/TOTP/WWW-Authenticate)?
            # 200 dönse de korumasiz ifsa degildir -> yanlis pozitifi engelle.
            if self._is_auth_gate(r):
                continue
            # HTML yanitlar SPA'larda genelde client-route kabugudur (veri degil).
            # HTML ise yalnizca admin/hassas ISARET tasiyorsa raporla; aksi halde
            # (JSON/text veri yaniti) dogrudan degerlendir. Bu, SPA rotalarindaki
            # yanlis-pozitifi kaldirir.
            ctype = r.headers.get("Content-Type", "").lower()
            is_html = "html" in ctype
            # Yalnizca tartismasiz altyapi/yonetim panelleri (mesru client-route
            # olamaz). Genel "password/admin" gibi ipuclari SPA sayfalarinda
            # yanlis-pozitif urettigi icin BILEREK dahil edilmedi.
            admin_marker = re.search(
                r"phpmyadmin|swagger-ui|swaggerui|actuator|graphiql|adminer|"
                r"kibana|grafana|jenkins|prometheus|\"openapi\"\s*:",
                r.text, re.IGNORECASE)
            if is_html and not admin_marker:
                continue
            # 200 + "yok" cevabindan belirgin farkli => gercek, erisilebilir uc.
            if r.status == 200 and (r.status != miss.status
                                    or similarity(r.text, miss.text) < 0.9) \
                    and len(r.text) > 0:
                sev = "Medium"
                low = path.lower()
                if any(k in low for k in ("admin", "manager", "console", "actuator",
                                          "phpmyadmin", "wp-admin", "env", "config")):
                    sev = "High"
                findings.append(Finding(
                    check_id=self.id, title="Kimlik dogrulamasiz erisilebilen uc: " + path,
                    severity=sev, confidence="Olasi", url=url, method="GET",
                    evidence="HTTP 200 dondu ve 'bulunamadi' cevabindan farkli; "
                             "kimlik dogrulama istemeden erisilebiliyor.",
                    detail="Yonetim/hassas uc kimlik dogrulama olmadan erisilebiliyorsa "
                           "yetkisiz erisim ve bilgi ifsasi olusur.",
                    remediation="Hassas/yonetim uclarini kimlik dogrulama ve rol-tabanli "
                                "erisim kontrolu ile koruyun; internete acmayin.",
                    cwe="CWE-284", references=[
                        "https://owasp.org/Top10/A01_2021-Broken_Access_Control/"],
                    repro="curl -sk -i '" + url + "'"))
        return findings


class IdorCheck(Check):
    id = "idor"
    name = "IDOR / Nesne-Seviyesi Yetki"

    HINT = re.compile(r"(^|_)(id|uid|pid|user|userid|account|acct|order|orderid|"
                      r"doc|docid|invoice|file|no|num|number|record)$", re.IGNORECASE)

    def run(self, ctx: ScanContext) -> List[Finding]:
        findings: List[Finding] = []
        for ip in ctx.injection_points:
            val = ip.params.get(ip.param, "")
            if not (self.HINT.search(ip.param) and val.isdigit()):
                continue
            f = self._test(ctx, ip, int(val))
            if f:
                findings.append(f)
        return findings

    def _test(self, ctx: ScanContext, ip: InjectionPoint, n: int):
        client = ctx.client
        try:
            base = client.baseline(ip)
        except Exception:  # noqa: BLE001
            return None
        if base.status != 200:
            return None
        # Var olmayacak buyuk bir kimlik: "gecersiz" cevap referansi.
        try:
            invalid = client.send_injection(ip, "999999999")
        except Exception:  # noqa: BLE001
            return None
        # Komsu kimlikler farkli ama GECERLI nesneler donduruyor mu?
        neighbors = [n - 1, n + 1, n + 2, 1]
        distinct = 0
        example = ""
        for m in neighbors:
            if m <= 0 or m == n:
                continue
            try:
                r = client.send_injection(ip, str(m))
            except Exception:  # noqa: BLE001
                continue
            if r.status != 200:
                continue
            # Gecersizden farkli (=gercek nesne) ve tabandan farkli (=baska nesne)
            if similarity(r.text, invalid.text) < 0.9 and \
                    similarity(r.text, base.text) < 0.98:
                distinct += 1
                if not example:
                    example = "{p}={m} -> {snip}".format(
                        p=ip.param, m=m, snip=r.text.strip()[:80])
        if distinct >= 1:
            return Finding(
                check_id=self.id, title="IDOR (yetkisiz nesne erisimi olasi)",
                severity="High", confidence="Olasi", url=ip.url, method=ip.method,
                param=ip.param,
                evidence="'{p}' kimligini degistirince farkli GECERLI nesneler "
                         "donuyor ({d} komsu). Ornek: {ex}".format(
                             p=ip.param, d=distinct, ex=example),
                detail="Nesne kimligi dogrudan kullaniciya birakilmis ve sunucu "
                       "sahiplik/yetki dogrulamiyor olabilir; baskalarinin verisine "
                       "erisim mumkun.",
                remediation="Her istekte nesne-seviyesi yetkilendirme yapin; "
                            "kullanicinin yalnizca kendi kaynagina erisebildigini "
                            "sunucu tarafinda dogrulayin. Tahmin edilemez kimlik "
                            "(UUID) kullanmak ek koruma saglar.",
                cwe="CWE-639", references=[
                    "https://owasp.org/Top10/A01_2021-Broken_Access_Control/"])
        return None

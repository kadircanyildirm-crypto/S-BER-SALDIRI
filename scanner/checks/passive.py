"""
scanner/checks/passive.py - Pasif (istek uretmeyen, mevcut cevaplara bakan)
kontroller: guvenlik basliklari, cerez bayraklari, CSRF token yoklugu,
bilgi sizintisi (stack trace / surum ifsasi).
"""
from __future__ import annotations

import re
from typing import Dict, List
from urllib.parse import urlparse

from ..models import Finding, Page
from .base import Check, ScanContext

# --------------------------------------------------------------------------
# 1) Guvenlik basliklari
# --------------------------------------------------------------------------
_SECURITY_HEADERS = {
    "content-security-policy": ("XSS ve veri enjeksiyonunu sinirlar.", "Medium"),
    "x-frame-options": ("Clickjacking'e karsi cerceveye almayi engeller "
                        "(veya CSP frame-ancestors).", "Low"),
    "x-content-type-options": ("MIME-sniffing'i engeller (nosniff).", "Low"),
    "referrer-policy": ("Referrer sizintisini azaltir.", "Low"),
    "permissions-policy": ("Tarayici ozelliklerini kisitlar.", "Info"),
}


class SecurityHeadersCheck(Check):
    id = "headers"
    name = "Guvenlik Basliklari"

    def run(self, ctx: ScanContext) -> List[Finding]:
        if not ctx.pages:
            return []
        page = ctx.pages[0]  # ana sayfa temsili
        lower = {k.lower(): v for k, v in page.headers.items()}
        findings: List[Finding] = []
        is_https = urlparse(page.url).scheme == "https"

        has_xfo = "x-frame-options" in lower
        csp = lower.get("content-security-policy", "")
        for header, (desc, sev) in _SECURITY_HEADERS.items():
            if header == "x-frame-options" and "frame-ancestors" in csp.lower():
                continue  # CSP frame-ancestors XFO yerine gecer
            if header not in lower:
                findings.append(Finding(
                    check_id=self.id, title="Eksik guvenlik basligi: " + header,
                    severity=sev, confidence="Kesin", url=page.url,
                    evidence="Cevapta '" + header + "' basligi yok.",
                    detail=desc, cwe="CWE-693",
                    remediation="'" + header + "' basligini uygun degerle ekleyin.",
                    references=["https://owasp.org/www-project-secure-headers/"],
                ))
        # HSTS sadece HTTPS icin anlamli
        if is_https and "strict-transport-security" not in lower:
            findings.append(Finding(
                check_id=self.id, title="Eksik guvenlik basligi: strict-transport-security",
                severity="Low", confidence="Kesin", url=page.url,
                evidence="HTTPS var ama HSTS basligi yok.",
                detail="HSTS, tarayiciyi yalnizca HTTPS kullanmaya zorlar.",
                remediation="Strict-Transport-Security: max-age=31536000; includeSubDomains ekleyin.",
                cwe="CWE-319", references=["https://owasp.org/www-project-secure-headers/"],
            ))
        # Surum ifsasi
        for h in ("server", "x-powered-by", "x-aspnet-version"):
            if h in lower and re.search(r"\d", lower[h]):
                findings.append(Finding(
                    check_id="info", title="Surum ifsasi: " + h,
                    severity="Info", confidence="Kesin", url=page.url,
                    evidence=h + ": " + lower[h],
                    detail="Sunucu/teknoloji surumu ifsa ediliyor; hedefli "
                           "saldirilari kolaylastirir.",
                    remediation="Sunucu banner'larini ve surum basliklarini gizleyin.",
                    cwe="CWE-200", references=[],
                ))
        return findings


# --------------------------------------------------------------------------
# 2) Cerez bayraklari
# --------------------------------------------------------------------------
class CookieFlagsCheck(Check):
    id = "cookies"
    name = "Cerez Guvenlik Bayraklari"

    def run(self, ctx: ScanContext) -> List[Finding]:
        findings: List[Finding] = []
        seen = set()
        for page in ctx.pages:
            is_https = urlparse(page.url).scheme == "https"
            for c in page.cookies:
                if c["name"] in seen:
                    continue
                seen.add(c["name"])
                missing = []
                if not c["httponly"]:
                    missing.append("HttpOnly")
                if is_https and not c["secure"]:
                    missing.append("Secure")
                if not c["samesite"]:
                    missing.append("SameSite")
                if missing:
                    findings.append(Finding(
                        check_id=self.id,
                        title="Cerez guvenlik bayragi eksik: " + c["name"],
                        severity="Low", confidence="Kesin", url=page.url,
                        evidence="'" + c["name"] + "' cerezinde eksik: "
                                 + ", ".join(missing),
                        detail="HttpOnly, JS erisimini; Secure, HTTP uzerinden "
                               "gonderimi; SameSite, CSRF'yi azaltir.",
                        remediation="Cereze HttpOnly, Secure ve SameSite bayraklarini ekleyin.",
                        cwe="CWE-1004",
                        references=["https://owasp.org/www-community/controls/SecureCookieAttribute"],
                    ))
        return findings


# --------------------------------------------------------------------------
# 3) CSRF token yoklugu (durum-degistiren POST formlari)
# --------------------------------------------------------------------------
class CsrfCheck(Check):
    id = "csrf"
    name = "CSRF Korumasi"

    TOKENISH = re.compile(r"csrf|xsrf|token|authenticity|nonce|__requestverification",
                          re.IGNORECASE)

    def run(self, ctx: ScanContext) -> List[Finding]:
        findings: List[Finding] = []
        seen_forms = set()
        # Yalnizca GERCEK HTML <form> POST'lari klasik CSRF vektorudur (tarayici
        # otomatik submit eder). JS/browser/HAR/OpenAPI'den kesfedilen API uclari
        # fetch/XHR ile cagrilir -> application/json + CORS preflight korur; bunlar
        # CSRF-FP kaynagidir, o yuzden elenir. Ayrimi 'source' verir:
        # crawler'in <form> etiketlerinden urettikleri source == "form".
        forms: Dict[str, Dict[str, str]] = {}
        for ip in ctx.injection_points:
            if ip.method != "POST" or ip.source != "form":
                continue
            if getattr(ip, "body_kind", "form") == "json":
                continue
            forms.setdefault(ip.url, dict(ip.params))
        for action, fields in forms.items():
            if action in seen_forms:
                continue
            seen_forms.add(action)
            if any(self.TOKENISH.search(name) for name in fields):
                continue  # token-benzeri alan var
            findings.append(Finding(
                check_id=self.id, title="CSRF token'i olmayan POST formu",
                severity="Medium", confidence="Olasi", url=action, method="POST",
                evidence="Form alanlari arasinda CSRF token benzeri bir alan yok: "
                         + ", ".join(list(fields.keys())[:8]),
                detail="Durum degistiren istek CSRF token ile korunmuyorsa, saldirgan "
                       "kurbanin oturumuyla islem tetikleyebilir.",
                remediation="Her durum-degistiren istekte sunucu-dogrulamali CSRF "
                            "token kullanin ve SameSite cerezleri uygulayin.",
                cwe="CWE-352",
                references=["https://owasp.org/www-community/attacks/csrf"],
            ))
        return findings


# --------------------------------------------------------------------------
# 4) Bilgi sizintisi (stack trace / hata detayi)
# --------------------------------------------------------------------------
_ERROR_SIGNATURES = [
    r"traceback \(most recent call last\)",
    r"exception in thread",
    r"\bat [a-z0-9_.]+\([A-Za-z0-9_]+\.java:\d+\)",
    r"fatal error:|parse error:|warning:\s*[a-z_]+\(",
    r"stack trace:",
    r"system\.[a-z.]+exception",
    r"undefined index|undefined variable",
]
_ERROR_RE = re.compile("|".join(_ERROR_SIGNATURES), re.IGNORECASE)


class InfoDisclosureCheck(Check):
    id = "info"
    name = "Bilgi Sizintisi"

    def run(self, ctx: ScanContext) -> List[Finding]:
        findings: List[Finding] = []
        for page in ctx.pages:
            m = _ERROR_RE.search(page.body)
            if m:
                findings.append(Finding(
                    check_id=self.id, title="Ayrintili hata/stack trace ifsasi",
                    severity="Low", confidence="Olasi", url=page.url,
                    evidence="Cevapta hata imzasi bulundu: " + m.group(0)[:80],
                    detail="Ayrintili hata mesajlari ic yapi, yol ve teknoloji "
                           "bilgisi sizdirir.",
                    remediation="Uretimde ayrintili hatalari kapatin; genel hata "
                                "sayfasi gosterin, detayi loglayin.",
                    cwe="CWE-209", references=[],
                ))
        return findings

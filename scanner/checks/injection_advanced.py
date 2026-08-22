"""
scanner/checks/injection_advanced.py - Ileri enjeksiyon kontrolleri.

- SSTI  : sablon motoruna aritmetik enjekte edip degerlendirildigini dogrular.
- NoSQL : Mongo/CouchDB benzeri motorlarda hata/atlatma imzalari.
- LDAP  : LDAP dizin sorgularinda hata imzalari.
- XPath : XPath sorgularinda hata imzalari.
Hepsi yikici degildir.
"""
from __future__ import annotations

import re
from typing import List

from ..models import Finding, InjectionPoint
from .base import Check, ScanContext
from .util import curl_repro

REFS_INJECTION = ["https://owasp.org/Top10/A03_2021-Injection/"]


# --------------------------------------------------------------------------
# SSTI - Server-Side Template Injection
# --------------------------------------------------------------------------
class SstiCheck(Check):
    id = "ssti"
    name = "Server-Side Template Injection"

    # (etiket, payload) - 91*97 = 8827 (rastgele sayfada gorunmesi cok dusuk)
    PAYLOADS = [
        ("Jinja2/Twig", "{{91*97}}"),
        ("Jinja2-alt", "${91*97}"),
        ("Freemarker", "#{91*97}"),
        ("Smarty", "{91*97}"),
        ("ERB/EJS", "<%= 91*97 %>"),
        ("Velocity", "#set($e=91*97)$e"),
        ("Razor", "@(91*97)"),
    ]
    EXPECTED = "8827"

    def run(self, ctx: ScanContext) -> List[Finding]:
        findings: List[Finding] = []
        for ip in ctx.injection_points:
            try:
                base = ctx.client.baseline(ip)
            except Exception:  # noqa: BLE001
                continue
            if self.EXPECTED in base.text:
                continue  # taban zaten iceriyorsa guvenilmez, atla
            for label, payload in self.PAYLOADS:
                value = "elab" + payload + "elab"
                try:
                    r = ctx.client.send_injection(ip, value)
                except Exception:  # noqa: BLE001
                    continue
                if self.EXPECTED in r.text:
                    findings.append(Finding(
                        check_id=self.id, title="Server-Side Template Injection ("
                        + label + ")", severity="Critical", confidence="Kesin",
                        url=ip.url, method=ip.method, param=ip.param,
                        evidence="Enjekte edilen '" + payload + "' sablon motorunda "
                                 "hesaplandi ve sonuc " + self.EXPECTED + " cevaba dustu.",
                        detail="Sablon motoru kullanici girdisini kod olarak "
                               "degerlendiriyor; cogu durumda uzaktan kod calistirmaya "
                               "(RCE) kadar gider.",
                        remediation="Kullanici girdisini ASLA sablon dizesine gomeyin; "
                                    "sabit sablon + veri baglama kullanin (autoescape acik). "
                                    "Kullaniciya sablon sozdizimi isletmeyin.",
                        cwe="CWE-1336", references=[
                            "https://owasp.org/www-project-web-security-testing-guide/"],
                        repro=curl_repro(ip, value)))
                    break
        return findings


# --------------------------------------------------------------------------
# Hata-temelli enjeksiyonlar icin ortak temel
# --------------------------------------------------------------------------
class _ErrorBasedInjection(Check):
    payloads: List[str] = []
    error_regex: "re.Pattern" = re.compile("")
    cwe: str = ""
    title: str = ""
    remediation: str = ""

    def run(self, ctx: ScanContext) -> List[Finding]:
        findings: List[Finding] = []
        for ip in ctx.injection_points:
            f = self._test(ctx, ip)
            if f:
                findings.append(f)
        return findings

    def _test(self, ctx: ScanContext, ip: InjectionPoint):
        try:
            base = ctx.client.baseline(ip)
        except Exception:  # noqa: BLE001
            return None
        base_errs = set(m.group(0).lower()
                        for m in self.error_regex.finditer(base.text))
        for payload in self.payloads:
            value = ip.params.get(ip.param, "") + payload
            try:
                r = ctx.client.send_injection(ip, value)
            except Exception:  # noqa: BLE001
                continue
            hits = [m.group(0) for m in self.error_regex.finditer(r.text)
                    if m.group(0).lower() not in base_errs]
            if hits:
                return Finding(
                    check_id=self.id, title=self.title, severity="High",
                    confidence="Kesin", url=ip.url, method=ip.method, param=ip.param,
                    evidence="Enjekte edilen " + repr(payload) + " sonrasi hata imzasi "
                             "belirdi: " + hits[0][:80],
                    detail="Parametre, ilgili sorgu diline guvensiz katiliyor.",
                    remediation=self.remediation, cwe=self.cwe,
                    references=REFS_INJECTION, repro=curl_repro(ip, value))
        return None


class NoSqlInjectionCheck(_ErrorBasedInjection):
    id = "nosqli"
    name = "NoSQL Injection"
    title = "NoSQL Injection"
    cwe = "CWE-943"
    payloads = ["'", "\"", "{", "[$ne]", "';return true;//", "\\"]
    error_regex = re.compile(
        r"mongoerror|mongodb|bson|e11000|casterror|\$where|couchdb|"
        r"unexpected token.*json|failed to parse", re.IGNORECASE)
    remediation = ("Sorgu operatorlerini kullanici girdisinden ayirin; girdiyi tip "
                   "olarak dogrulayin (string bekleniyorsa dict/operator reddedin), "
                   "ODM guvenli sorgu API'lerini kullanin.")


class LdapInjectionCheck(_ErrorBasedInjection):
    id = "ldapi"
    name = "LDAP Injection"
    title = "LDAP Injection"
    cwe = "CWE-90"
    payloads = ["*", "*)(uid=*", ")(|(cn=*", "admin*)((|", "*()|%26'"]
    error_regex = re.compile(
        r"javax\.naming|ldapexception|ldap:\s*error code|invalid dn|"
        r"com\.sun\.jndi\.ldap|not a valid ldap|protocolerror", re.IGNORECASE)
    remediation = ("LDAP filtre metakarakterlerini kacislayin (RFC 4515), girdiyi "
                   "allow-list ile dogrulayin ve parametreli LDAP API kullanin.")


class XPathInjectionCheck(_ErrorBasedInjection):
    id = "xpathi"
    name = "XPath Injection"
    title = "XPath Injection"
    cwe = "CWE-643"
    payloads = ["'", "\"", "' or '1'='1", "']", "count(//*)"]
    error_regex = re.compile(
        r"xpathexception|unclosed token|invalid expression|simplexpathengine|"
        r"ms\.internal\.xml|org\.apache\.xpath|xmlxpatheval|"
        r"expression must evaluate", re.IGNORECASE)
    remediation = ("XPath sorgularinda kullanici girdisini parametreli (precompiled) "
                   "olarak baglayin; metakarakterleri kacislayin veya allow-list uygulayin.")

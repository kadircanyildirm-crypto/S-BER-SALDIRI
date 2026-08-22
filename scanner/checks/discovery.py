"""
scanner/checks/discovery.py - Kesif tabanli kontroller.

- DirectoryListing : dizin listelemesi (autoindex) acik mi.
- GraphQLIntrospection : GraphQL introspection acik mi (sema sizar).
- DefaultCredentials : login formlarinda varsayilan/zayif kimlik bilgileri.
"""
from __future__ import annotations

import re
from typing import Dict, List, Set
from urllib.parse import urljoin, urlparse, urlunparse

from ..models import Finding, InjectionPoint
from .base import Check, ScanContext
from .util import similarity

# --------------------------------------------------------------------------
class DirectoryListingCheck(Check):
    id = "dirlisting"
    name = "Dizin Listeleme (autoindex)"

    SIG = re.compile(r"<title>\s*Index of /|Directory listing for|"
                     r">\s*Parent Directory\s*<|<h1>\s*Index of /", re.IGNORECASE)
    COMMON = ["/images/", "/img/", "/uploads/", "/files/", "/static/",
              "/assets/", "/backup/", "/backups/", "/tmp/", "/logs/", "/data/"]

    def run(self, ctx: ScanContext) -> List[Finding]:
        p = urlparse(ctx.target)
        root = urlunparse((p.scheme, p.netloc, "", "", "", ""))
        dirs: List[str] = []
        seen: Set[str] = set()

        def add(u: str):
            if u and u not in seen:
                seen.add(u)
                dirs.append(u)

        # Gezilen sayfalarin dizinleri + yaygin dizinler.
        for page in ctx.pages:
            pp = urlparse(page.url)
            segs = [s for s in pp.path.split("/") if s]
            acc = ""
            for s in segs[:-1]:
                acc += "/" + s
                add(urlunparse((pp.scheme, pp.netloc, acc + "/", "", "", "")))
        for c in self.COMMON:
            add(urljoin(root + "/", c.lstrip("/")))

        findings: List[Finding] = []
        for url in dirs[:20]:
            try:
                r = ctx.client.get(url, allow_redirects=False)
            except Exception:  # noqa: BLE001
                continue
            if r.status == 200 and self.SIG.search(r.text):
                findings.append(Finding(
                    check_id=self.id, title="Dizin listeleme acik", severity="Low",
                    confidence="Kesin", url=url, method="GET",
                    evidence="Dizin, autoindex (Index of/Directory listing) donduruyor.",
                    detail="Acik dizin listeleme, gizli dosya ve yapiyi ifsa eder.",
                    remediation="Web sunucusunda otomatik dizin listelemeyi kapatin "
                                "(Apache 'Options -Indexes', nginx 'autoindex off').",
                    cwe="CWE-548", references=[]))
        return findings


# --------------------------------------------------------------------------
class GraphQLIntrospectionCheck(Check):
    id = "graphql"
    name = "GraphQL Introspection"

    PATHS = ["/graphql", "/api/graphql", "/v1/graphql", "/graphql/console",
             "/graphiql", "/query"]
    QUERY = '{"query":"query{__schema{queryType{name} types{name}}}"}'
    SIG = re.compile(r"__schema|queryType|\"types\"", re.IGNORECASE)

    def _post_json(self, ctx: ScanContext, url: str):
        ctx.client.scope.assert_url(url)
        ctx.client._throttle()
        resp = ctx.client.session.request(
            "POST", url, data=self.QUERY.encode(),
            headers={"Content-Type": "application/json"},
            timeout=ctx.client.timeout, allow_redirects=False,
            verify=ctx.client.verify_tls)
        ctx.client.request_count += 1
        return resp.status_code, resp.text

    def run(self, ctx: ScanContext) -> List[Finding]:
        p = urlparse(ctx.target)
        root = urlunparse((p.scheme, p.netloc, "", "", "", ""))
        findings: List[Finding] = []
        for path in self.PATHS:
            url = urljoin(root + "/", path.lstrip("/"))
            try:
                status, text = self._post_json(ctx, url)
            except Exception:  # noqa: BLE001
                continue
            if status == 200 and self.SIG.search(text):
                findings.append(Finding(
                    check_id=self.id, title="GraphQL introspection acik",
                    severity="Low", confidence="Kesin", url=url, method="POST",
                    evidence="Introspection sorgusu sema bilgisini dondurdu (__schema).",
                    detail="Acik introspection, tum API semasini (tipler, alanlar) "
                           "saldirgana verir; saldiri yuzeyini haritalamayi kolaylastirir.",
                    remediation="Uretimde GraphQL introspection'i kapatin ve sorgu "
                                "derinlik/karmasiklik limitleri uygulayin.",
                    cwe="CWE-200", references=[
                        "https://owasp.org/www-project-web-security-testing-guide/"]))
                break
        return findings


# --------------------------------------------------------------------------
class DefaultCredentialsCheck(Check):
    id = "defaultcreds"
    name = "Varsayilan/Zayif Kimlik Bilgileri"

    USER_RE = re.compile(r"user|email|login|kullanici|account", re.IGNORECASE)
    PASS_RE = re.compile(r"pass|pwd|sifre|parola", re.IGNORECASE)
    PAIRS = [("admin", "admin"), ("admin", "password"), ("admin", "admin123"),
             ("root", "root"), ("test", "test"), ("admin", "123456")]

    def run(self, ctx: ScanContext) -> List[Finding]:
        # Login formlarini bul: POST + kullanici + parola alani.
        forms: Dict[str, Dict[str, str]] = {}
        for ip in ctx.injection_points:
            if ip.method == "POST":
                forms.setdefault(ip.url, dict(ip.params))
        findings: List[Finding] = []
        for action, fields in forms.items():
            user_f = next((n for n in fields if self.USER_RE.search(n)), None)
            pass_f = next((n for n in fields if self.PASS_RE.search(n)), None)
            if not (user_f and pass_f):
                continue
            f = self._test_form(ctx, action, fields, user_f, pass_f)
            if f:
                findings.append(f)
        return findings

    def _submit(self, ctx: ScanContext, action, fields, user_f, pass_f, u, p):
        data = dict(fields)
        data[user_f] = u
        data[pass_f] = p
        return ctx.client.post(action, data=data, allow_redirects=False)

    def _test_form(self, ctx, action, fields, user_f, pass_f):
        # Kesinlikle-yanlis bir giris tabani (basarisiz cevap nasil gorunuyor?)
        try:
            bad = self._submit(ctx, action, fields, user_f, pass_f,
                               "elab_nouser_zzz", "elab_wrong_zzz")
        except Exception:  # noqa: BLE001
            return None
        for u, p in self.PAIRS:
            try:
                r = self._submit(ctx, action, fields, user_f, pass_f, u, p)
            except Exception:  # noqa: BLE001
                continue
            # Basari isareti: durum farkli ( or) cevap yanlis-girise benzemiyor.
            status_changed = (r.status != bad.status)
            diff = similarity(r.text, bad.text) < 0.9
            success_word = re.search(r"logout|cikis|dashboard|hosgeldin|welcome|"
                                     r"basarili|success", r.text, re.IGNORECASE)
            if (status_changed or diff) and (success_word or r.status in (200, 302)):
                # Yanlis-giris de 200 olabilir; success_word yoksa daha temkinli ol.
                confidence = "Kesin" if success_word else "Olasi"
                return Finding(
                    check_id=self.id, title="Varsayilan/zayif kimlik bilgisi kabul edildi",
                    severity="High", confidence=confidence, url=action, method="POST",
                    param=user_f,
                    evidence="'" + u + "/" + p + "' denemesi, yanlis-giristen farkli "
                             "bir cevap dondurdu (durum/HTTP " + str(r.status) + ").",
                    detail="Uygulama yaygin varsayilan kimlik bilgilerini kabul ediyor.",
                    remediation="Varsayilan hesaplari kaldirin/kilitleyin, guclu parola "
                                "politikasi, rate-limit ve MFA uygulayin.",
                    cwe="CWE-1392", references=[
                        "https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_password"],
                    repro="curl -sk -X POST '" + action + "' --data '" + user_f + "=" +
                          u + "&" + pass_f + "=" + p + "'")
        return None

"""
scanner/checks/graphql_injection.py - GraphQL enjeksiyon / kotuye kullanim.

Introspection kontrolunun (discovery.GraphQLIntrospectionCheck) otesine gecer:
  (a) Arguman icine enjekte edilen metakarakter arka-uc DB hatasi sizdiriyor mu
      (SQL / NoSQL) -> enjeksiyon.
  (b) Introspection kapali olsa bile "Did you mean" alan onerisi ile sema sizar mi.
  (c) Sorgu yigin (batch) sinirsiz kabul ediliyor mu -> kaba-kuvvet/DoS yuzeyi.

Yikici degildir; yalnizca birkac tanimlama sorgusu gonderir (yetkili test).
"""
from __future__ import annotations

import re
from typing import List
from urllib.parse import urljoin

from ..models import Finding
from .base import Check, ScanContext

SQL_ERR = re.compile(
    r"(SQL syntax|SQLite|sqlite3|psql:|ORA-\d+|mysql_fetch|PG::|"
    r"unterminated quoted|syntax error at or near|near \")", re.I)
NOSQL_ERR = re.compile(
    r"(MongoError|BSON|E11000|unexpected token in JSON|failed to parse)", re.I)
SUGGEST = re.compile(r'Did you mean\s+"?[\w]+', re.I)

REFS = ["https://portswigger.net/web-security/graphql",
        "https://owasp.org/www-project-web-security-testing-guide/"]


def _looks_graphql(url: str) -> bool:
    u = url.lower()
    return "graphql" in u or "graphiql" in u


class GraphQLInjectionCheck(Check):
    id = "graphql_injection"
    name = "GraphQL Injection / Kotuye Kullanim"

    def _candidates(self, ctx: ScanContext) -> List[str]:
        out: List[str] = []
        for p in ctx.pages:
            if _looks_graphql(p.url) and p.url not in out:
                out.append(p.url)
        for path in ("/graphql", "/api/graphql"):
            u = urljoin(ctx.target, path)
            if u not in out:
                out.append(u)
        return out[:4]

    def _post(self, ctx: ScanContext, url: str, body):
        try:
            return ctx.client.request_json("POST", url, body)
        except Exception:  # noqa: BLE001
            return None

    def run(self, ctx: ScanContext) -> List[Finding]:
        findings: List[Finding] = []
        for url in self._candidates(ctx):
            probe = self._post(ctx, url, {"query": "{__typename}"})
            if probe is None:
                continue
            t0 = probe.text or ""
            is_gql = probe.status in (200, 400, 500) and (
                "__typename" in t0 or "\"errors\"" in t0 or "\"data\"" in t0)
            if not is_gql and not _looks_graphql(url):
                continue

            # (a) Hata-temelli enjeksiyon.
            inj = self._post(ctx, url, {"query": "{ user(id: \"1'\\\"\") { id } }"})
            if inj is not None:
                ti = inj.text or ""
                if SQL_ERR.search(ti) or NOSQL_ERR.search(ti):
                    findings.append(Finding(
                        check_id=self.id,
                        title="GraphQL argumaninda enjeksiyon (arka-uc hata sizintisi)",
                        severity="High", confidence="Kesin", url=url, method="POST",
                        param="query",
                        evidence="Enjekte edilen metakarakter arka-uc DB hatasi "
                                 "dondurdu: " + ti[:160],
                        detail="GraphQL resolver'i kullanici girdisini dogrudan bir "
                               "veritabani sorgusuna koyuyor; SQL/NoSQL enjeksiyonuna "
                               "acik.",
                        remediation="Parametreli sorgu/ORM kullanin, girdiyi dogrulayin, "
                                    "hata mesajlarini istemciye sizdirmayin.",
                        cwe="CWE-89", references=REFS,
                        repro="POST " + url + "  body: {\"query\":\"{user(id:\\\"1'\\\"){id}}\"}"))
                    continue  # bu uc icin en ciddi bulgu yeterli

            # (b) Alan onerisi -> sema sizintisi.
            sug = self._post(ctx, url, {"query": "{ usr }"})
            if sug is not None:
                m = SUGGEST.search(sug.text or "")
                if m:
                    findings.append(Finding(
                        check_id=self.id,
                        title="GraphQL alan onerisi ile sema sizintisi",
                        severity="Medium", confidence="Kesin", url=url, method="POST",
                        param="query",
                        evidence="Hatali alan adi 'Did you mean' onerisi dondurdu: "
                                 + m.group(0)[:120],
                        detail="Alan onerileri (didYouMean), introspection kapali olsa "
                               "dahi semayi parca parca ifsa eder.",
                        remediation="Uretimde alan onerilerini kapatin, introspection'i "
                                    "devre disi birakin.",
                        cwe="CWE-200", references=REFS,
                        repro="POST " + url + "  body: {\"query\":\"{usr}\"}"))

            # (c) Sorgu yigin (batch) kabulu.
            batch = self._post(ctx, url, [{"query": "{__typename}"},
                                          {"query": "{__typename}"}])
            if batch is not None and (batch.text or "").count("__typename") >= 2:
                findings.append(Finding(
                    check_id=self.id,
                    title="GraphQL sorgu yigini (batching) sinirsiz kabul ediliyor",
                    severity="Medium", confidence="Olasi", url=url, method="POST",
                    evidence="Tek istekte birden cok sorgu calisti (batch); hiz-sinir "
                             "atlatma ve kaynak tuketimi (DoS) yuzeyi.",
                    detail="Yigin sorgular kaba-kuvvet ve tek istekte cok islem icin "
                           "kullanilabilir.",
                    remediation="Sorgu derinligi/karmasiklik/maliyet ve yigin boyutu "
                                "limiti uygulayin.",
                    cwe="CWE-770", references=REFS,
                    repro="POST " + url + "  body: [{\"query\":\"{__typename}\"},"
                          "{\"query\":\"{__typename}\"}]"))
        return findings

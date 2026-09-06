"""
scanner/checks/race_condition.py - Race Condition / TOCTOU posture kontrolu.

Durum-degistiren uclara KONTROLLU ve KUCUK bir es-zamanli istek demeti gonderir
(varsayilan 6, sabit ust sinir). Tumu 2xx donuyor ve hicbir hiz-sinirlama /
kilitleme / idempotency sinyali yoksa, olasi bir yaris (race) penceresi olarak
raporlar (Olasi -> elle dogrulanmali).

GUVENLIK: yalnizca POST/PUT/PATCH; silme/odeme cagristiran uclar (delete/remove/
pay/charge/transfer...) ATLANIR. Toplam istek sabit sinirlidir; yikici degildir.
Yalnizca kapsam ici hedefe gider (scope.assert_url).
"""
from __future__ import annotations

import concurrent.futures as cf
from typing import Dict, List, Tuple

import requests

from ..models import Finding, InjectionPoint
from .base import Check, ScanContext

BURST = 6            # es-zamanli istek sayisi
MAX_ENDPOINTS = 3    # test edilecek benzersiz uc sayisi
SKIP_HINTS = ("delete", "remove", "destroy", "pay", "charge", "transfer",
              "withdraw", "purchase", "order", "logout")
RATE_HEADERS = ("retry-after", "x-ratelimit-remaining", "x-ratelimit-limit",
                "x-rate-limit-remaining", "ratelimit-remaining")

REFS = ["https://owasp.org/www-community/vulnerabilities/Race_Conditions",
        "https://portswigger.net/web-security/race-conditions"]


def _skip(url: str) -> bool:
    u = url.lower()
    return any(h in u for h in SKIP_HINTS)


class RaceConditionCheck(Check):
    id = "race"
    name = "Race Condition / TOCTOU"

    def _fire(self, ctx: ScanContext, ip: InjectionPoint) -> Tuple[int, Dict[str, str]]:
        # ETIK KILIT: kapsam disi ise gonderme.
        ctx.client.scope.assert_url(ip.url)
        sess = requests.Session()
        sess.headers.update({"User-Agent": "EtikSiberLab-Scanner/1.0 "
                             "(+authorized-testing-only)"})
        try:
            if ip.where == "query":
                r = sess.request(ip.method, ip.url, params=ip.params,
                                 timeout=ctx.client.timeout, allow_redirects=False,
                                 verify=ctx.client.verify_tls)
            elif getattr(ip, "body_kind", "form") == "json":
                r = sess.request(ip.method, ip.url, json=ip.params,
                                 timeout=ctx.client.timeout, allow_redirects=False,
                                 verify=ctx.client.verify_tls)
            else:
                r = sess.request(ip.method, ip.url, data=ip.params,
                                 timeout=ctx.client.timeout, allow_redirects=False,
                                 verify=ctx.client.verify_tls)
            hdrs = {k.lower(): v for k, v in r.headers.items()}
            return r.status_code, hdrs
        except requests.RequestException:
            return 0, {}
        finally:
            sess.close()

    def _pick(self, ctx: ScanContext) -> List[InjectionPoint]:
        seen = set()
        picked: List[InjectionPoint] = []
        for ip in ctx.injection_points:
            if ip.method.upper() not in ("POST", "PUT", "PATCH"):
                continue
            if _skip(ip.url):
                continue
            if ip.url in seen:
                continue
            seen.add(ip.url)
            picked.append(ip)
            if len(picked) >= MAX_ENDPOINTS:
                break
        return picked

    def run(self, ctx: ScanContext) -> List[Finding]:
        findings: List[Finding] = []
        for ip in self._pick(ctx):
            results: List[Tuple[int, Dict[str, str]]] = []
            with cf.ThreadPoolExecutor(max_workers=BURST) as ex:
                futs = [ex.submit(self._fire, ctx, ip) for _ in range(BURST)]
                for fut in cf.as_completed(futs):
                    results.append(fut.result())

            ok = [st for st, _ in results if 200 <= st < 300]
            rate_limited = any(
                st == 429 or any(h in hd for h in RATE_HEADERS)
                for st, hd in results)

            if len(ok) >= BURST and not rate_limited:
                findings.append(Finding(
                    check_id=self.id,
                    title="Olasi yaris kosulu (race condition / TOCTOU) penceresi",
                    severity="Medium", confidence="Olasi", url=ip.url,
                    method=ip.method, param=ip.param,
                    evidence="{n} es-zamanli istek de basarili (2xx) dondu; hiz-sinir/"
                             "kilitleme sinyali yok.".format(n=len(ok)),
                    detail="Durum-degistiren uc, es-zamanli isteklerde atomik degilse "
                           "cift-harcama/limit-asma gibi TOCTOU zafiyetleri olusabilir. "
                           "Kesin dogrulama icin elle senaryo gerekir.",
                    remediation="Kritik islemlerde idempotency anahtari, veritabani "
                                "kilidi/transaction ve sunucu tarafli hiz-sinirlama "
                                "uygulayin.",
                    cwe="CWE-362", references=REFS,
                    repro="{n}x es-zamanli {m} {u}".format(n=BURST, m=ip.method,
                                                           u=ip.url)))
        return findings

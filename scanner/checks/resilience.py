"""
scanner/checks/resilience.py - SAVUNMA / DAYANIKLILIK degerlendirmeleri.

Bu kontroller "saldiri olsa hedef ne kadar dayanir/savunur?" sorusuna bakar.
Saldiri araci DEGILDIR: yikici teknik uretmez, yalnizca savunma durusunu olcer.

  DosResilienceCheck : Kontrollu, KUCUK ve sabit-sinirli bir istek demeti (burst)
      gonderip hedefin hiz-sinirlama (rate limit / 429 / Retry-After) uygulayip
      uygulamadigini olcer. Amac: dis kaynakli kaba-kuvvet/DoS'a ne kadar
      dayanikli oldugunu gostermek. Sel/flood YAPILMAZ (varsayilan 15 istek).

  DefensePostureCheck : Zararli-yukleme savunmasi (dosya yukleme kisitlari) ve
      tespit/izlenebilirlik (istek-kimligi/korelasyon basligi) durusunu raporlar.
      Boylece "kotu amacli icerik yuklense / saldiri gizlense ne olur?" sorusuna
      savunma tarafindan bakilir.
"""
from __future__ import annotations

import concurrent.futures as cf
import re
from typing import Dict, List, Tuple

import requests

from ..models import Finding
from .base import Check, ScanContext

UA = "EtikSiberLab-Scanner/1.0 (+authorized-testing-only)"
RATE_HEADERS = ("retry-after", "x-ratelimit-remaining", "x-ratelimit-limit",
                "x-rate-limit-remaining", "ratelimit-remaining", "ratelimit-limit")
TRACE_HEADERS = ("x-request-id", "x-correlation-id", "x-trace-id",
                 "x-amzn-trace-id", "request-id", "traceparent", "x-b3-traceid")

FILE_INPUT = re.compile(r'<input[^>]+type=["\']?file["\']?', re.I)


# --------------------------------------------------------------------------
# DoS / rate-limit dayanikliligi
# --------------------------------------------------------------------------
class DosResilienceCheck(Check):
    id = "dos_resilience"
    name = "DoS Dayanikliligi / Rate-Limit"

    BURST = 15            # sabit, kucuk ust sinir (sel degil)
    REFS = ["https://owasp.org/www-community/attacks/Denial_of_Service",
            "https://cheatsheetseries.owasp.org/cheatsheets/"
            "Denial_of_Service_Cheat_Sheet.html"]

    def _one(self, ctx: ScanContext, url: str) -> Tuple[int, Dict[str, str]]:
        ctx.client.scope.assert_url(url)           # ETIK KILIT
        sess = requests.Session()
        sess.headers.update({"User-Agent": UA})
        try:
            r = sess.get(url, timeout=ctx.client.timeout, allow_redirects=False,
                         verify=ctx.client.verify_tls)
            return r.status_code, {k.lower(): v for k, v in r.headers.items()}
        except requests.RequestException:
            return 0, {}
        finally:
            sess.close()

    def run(self, ctx: ScanContext) -> List[Finding]:
        url = ctx.target
        results: List[Tuple[int, Dict[str, str]]] = []
        with cf.ThreadPoolExecutor(max_workers=self.BURST) as ex:
            futs = [ex.submit(self._one, ctx, url) for _ in range(self.BURST)]
            for fut in cf.as_completed(futs):
                results.append(fut.result())

        sent = [r for r in results if r[0] != 0]
        if not sent:
            return []
        throttled = sum(1 for st, hd in sent
                        if st in (429, 503) or any(h in hd for h in RATE_HEADERS))
        has_rate_headers = any(any(h in hd for h in RATE_HEADERS) for _, hd in sent)

        if throttled == 0 and not has_rate_headers:
            return [Finding(
                check_id=self.id,
                title="Hiz-sinirlama (rate limiting) yok - DoS/kaba-kuvvete dusuk "
                      "dayaniklilik",
                severity="Medium", confidence="Kesin", url=url, method="GET",
                evidence="{n} hizli es-zamanli istek de sinirlanmadan (429/Retry-After "
                         "yok) islendi.".format(n=len(sent)),
                detail="Sunucu ard arda gelen istekleri kisitlamiyor; dis kaynakli "
                       "kaba-kuvvet, kimlik denemesi ve uygulama-katmani DoS'a karsi "
                       "dayaniksiz. (Kucuk, kontrollu demetle olculdu; flood "
                       "yapilmadi.)",
                remediation="Uc/IP/kullanici bazli hiz-sinirlama (rate limiting), "
                            "istek kotasi, WAF/ters-proxy koruma ve pahali uclarda "
                            "captcha/backoff uygulayin.",
                cwe="CWE-770", references=self.REFS,
                repro="{n}x es-zamanli GET {u} (429 gozlenmedi)".format(
                    n=self.BURST, u=url))]

        return [Finding(
            check_id=self.id,
            title="Hiz-sinirlama tespit edildi (savunma mevcut)",
            severity="Info", confidence="Kesin", url=url, method="GET",
            evidence="{t}/{n} istek sinirlandi (429/503 veya rate-limit basligi).".format(
                t=throttled, n=len(sent)),
            detail="Sunucu yogun istekleri kisitliyor; DoS/kaba-kuvvete karsi temel "
                   "dayaniklilik var. Esikleri ve captcha/backoff'u yine de gozden "
                   "gecirin.",
            remediation="Rate-limit esiklerini yuke gore ayarlayin; dagitik (L3/L4) "
                        "DDoS icin ayrica ters-proxy/CDN katmani onerilir.",
            cwe="CWE-770", references=self.REFS,
            repro="{n}x es-zamanli GET {u}".format(n=self.BURST, u=url))]


# --------------------------------------------------------------------------
# Savunma durusu: yukleme guvenligi + izlenebilirlik (tespit/evasion tarafi)
# --------------------------------------------------------------------------
class DefensePostureCheck(Check):
    id = "defense_posture"
    name = "Savunma Durusu (yukleme / izlenebilirlik)"

    REFS = ["https://cheatsheetseries.owasp.org/cheatsheets/"
            "File_Upload_Cheat_Sheet.html",
            "https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html"]

    def run(self, ctx: ScanContext) -> List[Finding]:
        findings: List[Finding] = []

        # 1) Zararli-icerik yuklemesine karsi: dosya yukleme alani var mi?
        for page in ctx.pages[:15]:
            if FILE_INPUT.search(page.body or ""):
                findings.append(Finding(
                    check_id=self.id,
                    title="Dosya yukleme alani - zararli yukleme savunmasi dogrulanmali",
                    severity="Low", confidence="Olasi", url=page.url, method="GET",
                    evidence="Sayfada <input type=file> bulundu.",
                    detail="Dosya yukleme, tip/boyut/uzanti kisitlamasi ve zararli-"
                           "yazilim (AV) taramasi yoksa web-shell/malware yuklemesi "
                           "icin kullanilabilir.",
                    remediation="Sunucu tarafinda izin-listesi (uzanti+MIME), boyut "
                                "limiti, yeniden adlandirma, web-kok disi depolama ve "
                                "AV taramasi uygulayin; yuklenen dosyalari calistirmayin.",
                    cwe="CWE-434", references=self.REFS,
                    repro="curl -sk " + page.url + "  # <input type=file>"))
                break  # tek ornek yeterli

        # 2) Tespit/izlenebilirlik (saldiri gizlenirse iz kalir mi?)
        has_trace = False
        for page in ctx.pages[:15]:
            low = {k.lower() for k in page.headers.keys()}
            if any(h in low for h in TRACE_HEADERS):
                has_trace = True
                break
        if ctx.pages and not has_trace:
            findings.append(Finding(
                check_id=self.id,
                title="Izlenebilirlik zayif - istek-kimligi/korelasyon basligi yok",
                severity="Low", confidence="Olasi", url=ctx.target, method="GET",
                evidence="Cevaplarda X-Request-ID / korelasyon basligi gorulmedi.",
                detail="Istek-kimligi/korelasyon kimligi yoksa saldiri tespiti ve "
                       "adli analiz (olay sonrasi iz surme) zorlasir; saldirganin "
                       "eylemlerini gizlemesi kolaylasir.",
                remediation="Her istege korelasyon kimligi (X-Request-ID) atayin, "
                            "merkezi/degistirilemez loglama ve uyari (alerting) "
                            "kurun; guvenlik olaylarini izleyin.",
                cwe="CWE-778", references=self.REFS,
                repro="curl -sI " + ctx.target + "  # X-Request-ID yok"))
        return findings

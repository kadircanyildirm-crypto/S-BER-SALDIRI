"""
scanner/checks/idor_auto.py - IDOR OTOMASYONU (path + param, oturumlu).

Mevcut basit 'idor' check'inden farki:
  - Hem PATH segment ID'lerini (/api/user/123) hem query param ID'lerini test eder.
  - Oturumlu calisir (--cookie/--login/--har ile kimlik verilirse gercek IDOR).
  - Fark-tabanli karar: TABAN (kendi id) vs KOMSU id vs GECERSIZ id.
  - Yanlis-pozitifi azaltmak icin yalnizca HASSAS/KULLANICIYA-OZEL kaynaklarda
    raporlar (public koleksiyonlar, ornek /api/anime/123, elenir).

Karar mantigi (bir kimlik konumu icin):
  taban(N) 200 doner  ->  komsu(M) 200 + gecersizden farkli + tabandan farkli
  => baska kullanicinin GECERLI kaynagina erisim olasi (IDOR).
"""
from __future__ import annotations

import re
from typing import List, Set, Tuple
from urllib.parse import urlparse, urlunparse

from ..models import Finding, InjectionPoint
from .base import Check, ScanContext
from .util import similarity

# Kullaniciya-ozel / hassas kaynak ipuclari (IDOR yalnizca bunlarda anlamli)
SENSITIVE = re.compile(
    r"user|users|account|acct|profile|me|order|orders|invoice|payment|cart|"
    r"watchlist|favorite|favourites|notification|message|inbox|settings|"
    r"private|billing|address|subscription|membership|ticket|document|"
    r"kullanici|hesap|siparis|mesaj|bildirim|ayar",
    re.IGNORECASE)
# Kimlik parametre adi ipuclari
PARAM_ID = re.compile(r"(^|_)(id|uid|pid|userid|user_id|account|order|doc|"
                      r"invoice|no|num)$", re.IGNORECASE)
INVALID_ID = "999999997"


class IdorAutoCheck(Check):
    id = "idor_auto"
    name = "IDOR Otomasyonu (path+param, oturumlu)"

    def run(self, ctx: ScanContext) -> List[Finding]:
        findings: List[Finding] = []
        seen: Set[str] = set()

        # --- 1) PATH segment ID'leri (tum kesfedilen URL'ler) ---
        urls = set()
        for pg in ctx.pages:
            urls.add(pg.url)
        for ip in ctx.injection_points:
            urls.add(ip.url)
        for url in urls:
            for f in self._test_path_ids(ctx, url):
                key = f.url + "|" + (f.param or "")
                if key not in seen:
                    seen.add(key)
                    findings.append(f)

        # --- 2) Query param ID'leri (oturumlu, hassas kaynakta) ---
        for ip in ctx.injection_points:
            if ip.where != "query":
                continue
            val = ip.params.get(ip.param, "")
            if not (PARAM_ID.search(ip.param) and val.isdigit()):
                continue
            if not SENSITIVE.search(ip.url):
                continue
            f = self._test_param_id(ctx, ip, int(val))
            if f:
                key = f.url + "|" + (f.param or "")
                if key not in seen:
                    seen.add(key)
                    findings.append(f)
        return findings

    # ---- PATH tabanli ----
    def _numeric_segments(self, path: str) -> List[Tuple[int, int]]:
        """(segment_index, deger) listesi — sadece sayisal segmentler."""
        parts = path.split("/")
        out = []
        for i, seg in enumerate(parts):
            if seg.isdigit() and int(seg) > 0:
                out.append((i, int(seg)))
        return out

    def _with_segment(self, url: str, idx: int, new_val) -> str:
        p = urlparse(url)
        parts = p.path.split("/")
        parts[idx] = str(new_val)
        return urlunparse((p.scheme, p.netloc, "/".join(parts), p.params,
                           p.query, ""))

    def _test_path_ids(self, ctx: ScanContext, url: str) -> List[Finding]:
        p = urlparse(url)
        if not SENSITIVE.search(p.path):
            return []  # yalnizca hassas kaynaklar
        segs = self._numeric_segments(p.path)
        if not segs:
            return []
        out: List[Finding] = []
        for idx, n in segs:
            try:
                base = ctx.client.get(url, allow_redirects=False)
            except Exception:  # noqa: BLE001
                continue
            if base.status != 200:
                continue  # oturum yoksa/erisim yoksa taban yok -> anlamsiz
            try:
                inv = ctx.client.get(self._with_segment(url, idx, INVALID_ID),
                                     allow_redirects=False)
            except Exception:  # noqa: BLE001
                continue
            hit = self._probe_neighbors(ctx, base, inv,
                                        lambda m: self._with_segment(url, idx, m), n)
            if hit:
                out.append(self._finding(
                    url, "path-segment[{i}]={n}".format(i=idx, n=n), hit))
        return out

    # ---- PARAM tabanli ----
    def _test_param_id(self, ctx: ScanContext, ip: InjectionPoint, n: int):
        try:
            base = ctx.client.baseline(ip)
        except Exception:  # noqa: BLE001
            return None
        if base.status != 200:
            return None
        try:
            inv = ctx.client.send_injection(ip, INVALID_ID)
        except Exception:  # noqa: BLE001
            return None
        hit = self._probe_neighbors(
            ctx, base, inv,
            lambda m: None, n, ip=ip)
        if hit:
            return self._finding(ip.url, "param " + ip.param, hit, method=ip.method,
                                 param=ip.param)
        return None

    # ---- ortak: komsu id'leri dene ----
    def _probe_neighbors(self, ctx, base, inv, url_fn, n, ip=None):
        for m in (n - 1, n + 1, n + 2, 1, 2):
            if m <= 0 or m == n:
                continue
            try:
                if ip is not None:
                    r = ctx.client.send_injection(ip, str(m))
                else:
                    r = ctx.client.get(url_fn(m), allow_redirects=False)
            except Exception:  # noqa: BLE001
                continue
            if r.status != 200:
                continue
            # gecersizden farkli (=gercek nesne) VE tabandan farkli (=baska nesne)
            if similarity(r.text, inv.text) < 0.9 and \
                    similarity(r.text, base.text) < 0.98:
                return {"neighbor": m,
                        "snippet": r.text.strip()[:90].replace("\n", " ")}
        return None

    def _finding(self, url, where, hit, method="GET", param=None) -> Finding:
        return Finding(
            check_id=self.id, title="IDOR (yetkisiz nesne erisimi olasi)",
            severity="High", confidence="Olasi", url=url, method=method,
            param=param or where,
            evidence="{w}: id={n} komsu nesnesi 200 + gecersizden VE tabandan farkli "
                     "geldi. Ornek: {s}".format(w=where, n=hit["neighbor"],
                                                s=hit["snippet"]),
            detail="Hassas/kullaniciya-ozel bir kaynakta nesne kimligi degistirilince "
                   "baska bir gecerli nesne donuyor; sunucu sahiplik/yetki "
                   "dogrulamiyor olabilir (IDOR).",
            remediation="Her istekte nesne-seviyesi yetkilendirme yapin (kaynak "
                        "sahibi == oturum kullanicisi mi?). Tahmin edilemez kimlik "
                        "(UUID) ek koruma saglar.",
            cwe="CWE-639", references=[
                "https://owasp.org/Top10/A01_2021-Broken_Access_Control/"])

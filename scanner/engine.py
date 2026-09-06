"""
scanner/engine.py - Tarama akisini yoneten motor.

Adimlar:
  1) Hedefi gez (crawl) -> sayfalar + enjeksiyon noktalari.
  2) Secili kontrolleri sirayla calistir.
  3) Bulgulari topla, ciddiyet ve tekrar bazinda sirala/tekillestir.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, List, Optional

from .checks import ScanContext, all_checks
from .checks.base import Check
from .crawler import Crawler
from .http_client import Client
from .models import Finding


@dataclass
class ScanResult:
    target: str
    findings: List[Finding] = field(default_factory=list)
    pages_crawled: int = 0
    injection_points: int = 0
    requests_sent: int = 0
    llm_analysis: object = None  # opsiyonel: scanner.llm.LLMAnalysis (varsa)


ProgressFn = Callable[[str], None]

# Deterministik (payload uretmeyen) kontroller: tekrar dogrulamaya gerek yok.
_DETERMINISTIC = {
    "headers", "cookies", "csrf", "info", "tls", "cors", "methods",
    "clickjacking", "portscan", "dnsrecon", "techstack", "exposure",
    "dirlisting", "graphql", "forcedbrowse", "js_secrets", "jwt",
}


def _dedupe(findings: List[Finding]) -> List[Finding]:
    seen = set()
    out = []
    for f in findings:
        key = (f.check_id, f.title, f.url, f.param)
        if key in seen:
            continue
        seen.add(key)
        out.append(f)
    return out


def run_scan(client: Client, target: str,
             checks: Optional[List[Check]] = None,
             max_pages: int = 60, max_depth: int = 3,
             oob: object = None,
             extra_points: Optional[List] = None,
             discover_js: bool = True,
             browser: bool = False,
             browser_cookies: Optional[dict] = None,
             verify: bool = False,
             progress: Optional[ProgressFn] = None) -> ScanResult:
    checks = checks if checks is not None else all_checks()
    say = progress or (lambda _m: None)

    say("Gezinme (crawl) basliyor: " + target)
    crawler = Crawler(client, max_pages=max_pages, max_depth=max_depth)
    pages, injection_points = crawler.crawl(target)
    say("Gezinme bitti: {p} sayfa, {i} enjeksiyon noktasi.".format(
        p=len(pages), i=len(injection_points)))

    # --- Gercek tarayici (headless Chromium) ile JS-render + istek yakalama ---
    if browser:
        try:
            from .browser import render_and_capture
            b_pages, b_points = render_and_capture(
                target, client.scope, cookies=browser_cookies, progress=say)
            pages += b_pages
            injection_points += b_points
            say("Browser: +{p} sayfa, +{i} enjeksiyon noktasi.".format(
                p=len(b_pages), i=len(b_points)))
        except Exception as exc:  # noqa: BLE001
            say("Browser render atlandi: " + str(exc)[:120])

    # --- SPA/API endpoint kesfi (Strix-yonu upgrade) ---
    if discover_js:
        try:
            from .ingest import from_js
            js_points = from_js(client, pages, target)
            if js_points:
                say("JS kesfi: +{n} API enjeksiyon noktasi.".format(n=len(js_points)))
                injection_points += js_points
        except Exception as exc:  # noqa: BLE001
            say("JS kesfi atlandi: " + repr(exc))
    if extra_points:
        say("Ice aktarilan: +{n} enjeksiyon noktasi.".format(n=len(extra_points)))
        injection_points += extra_points

    # Birlestir + tekillestir
    _seen = set()
    _merged = []
    for ip in injection_points:
        k = (ip.method, ip.url, ip.where, ip.param, getattr(ip, "body_kind", "form"))
        if k in _seen:
            continue
        _seen.add(k)
        _merged.append(ip)
    injection_points = _merged
    say("Toplam enjeksiyon noktasi: {n}".format(n=len(injection_points)))

    ctx = ScanContext(client=client, target=target, pages=pages,
                      injection_points=injection_points, oob=oob)

    findings: List[Finding] = []
    for check in checks:
        say("Kontrol calisiyor: " + check.name)
        try:
            found = check.run(ctx)
        except Exception as exc:  # noqa: BLE001
            say("  ! '" + check.name + "' hata verdi: " + repr(exc))
            found = []
        if found:
            say("  -> {n} bulgu.".format(n=len(found)))
        findings.extend(found)

    findings = _dedupe(findings)

    # --- Adversarial dogrulama: aktif bulgulari ikinci turda yeniden test et ---
    if verify:
        active_ids = {f.check_id for f in findings if f.check_id not in _DETERMINISTIC}
        if active_ids:
            say("Dogrulama turu (adversarial verify): {n} aktif kontrol tekrar "
                "kosuluyor...".format(n=len(active_ids)))
            second = []
            for check in checks:
                if check.id in active_ids:
                    try:
                        second.extend(check.run(ctx))
                    except Exception:  # noqa: BLE001
                        pass
            second_keys = {(f.check_id, f.url, f.param) for f in second}
            kept = []
            dropped = 0
            for f in findings:
                if f.check_id in _DETERMINISTIC:
                    kept.append(f)
                elif (f.check_id, f.url, f.param) in second_keys:
                    if "dogrulandi" not in f.confidence:
                        f.confidence = f.confidence + " + dogrulandi (2x)"
                    kept.append(f)
                else:
                    dropped += 1
            say("Dogrulama bitti: {k} bulgu tekrar etti (onaylandi), {d} tekrar "
                "etmedi (elendi).".format(
                    k=len([x for x in kept if x.check_id not in _DETERMINISTIC]),
                    d=dropped))
            findings = kept

    findings.sort(key=lambda f: f.sort_key())

    return ScanResult(
        target=target, findings=findings, pages_crawled=len(pages),
        injection_points=len(injection_points), requests_sent=client.request_count,
    )

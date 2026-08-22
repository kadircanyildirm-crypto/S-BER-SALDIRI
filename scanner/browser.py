"""
scanner/browser.py - Gercek tarayici (headless Chromium) ile JS-render + istek yakalama.

Klasik crawler ve statik JS regex'in otesinde: sayfayi gercekten calistirir,
SPA'nin urettigi TUM network isteklerini (fetch/xhr, method + govde dahil)
yakalar ve enjeksiyon noktasina cevirir. Oturum cerezleriyle authenticated
render yapabilir. Playwright opsiyonel bagimliliktir; kurulu degilse net hata.

Kurulum:  pip install playwright && python -m playwright install chromium
"""
from __future__ import annotations

import json
from typing import Dict, List, Optional, Tuple
from urllib.parse import parse_qsl, urlparse

from .ingest import _dedupe, _points_from_request
from .models import InjectionPoint, Page


def available() -> bool:
    try:
        import playwright  # noqa: F401
        return True
    except ImportError:
        return False


def _page_obj(page, resp) -> Page:
    try:
        body = page.content()
    except Exception:  # noqa: BLE001
        body = ""
    status = 200
    headers: Dict[str, str] = {}
    if resp is not None:
        try:
            status = resp.status
            headers = dict(resp.headers)
        except Exception:  # noqa: BLE001
            pass
    return Page(url=page.url, status=status, headers=headers, body=body,
                cookies=[], elapsed=0.0)


def render_and_capture(target: str, scope, cookies: Optional[Dict[str, str]] = None,
                       max_routes: int = 6, timeout_ms: int = 15000,
                       progress=None) -> Tuple[List[Page], List[InjectionPoint]]:
    if not available():
        raise RuntimeError(
            "Playwright kurulu degil. Kurulum: pip install playwright && "
            "python -m playwright install chromium")
    from playwright.sync_api import sync_playwright  # lazy import

    say = progress or (lambda _m: None)
    pages: List[Page] = []
    collected: List[Tuple[str, str, Optional[str]]] = []
    target_host = urlparse(target).hostname or ""

    with sync_playwright() as pw:
        browser = pw.chromium.launch(headless=True)
        ctx = browser.new_context(ignore_https_errors=True)
        if cookies:
            try:
                ctx.add_cookies([
                    {"name": k, "value": v, "domain": target_host, "path": "/"}
                    for k, v in cookies.items()])
            except Exception:  # noqa: BLE001
                pass
        page = ctx.new_page()
        page.on("request", lambda req: collected.append(
            (req.method, req.url, req.post_data)))

        def _goto(url: str):
            try:
                return page.goto(url, wait_until="networkidle", timeout=timeout_ms)
            except Exception:  # noqa: BLE001
                try:
                    return page.goto(url, wait_until="load", timeout=timeout_ms)
                except Exception:  # noqa: BLE001
                    return None

        resp = _goto(target)
        pages.append(_page_obj(page, resp))
        say("Browser render: ana sayfa yuklendi, istekler yakalaniyor...")

        # Ayni kaynaktaki gezinme baglarindan birkacini daha ziyaret et (SPA rotalari)
        try:
            links = page.eval_on_selector_all(
                "a[href]", "els => els.map(e => e.href)")
        except Exception:  # noqa: BLE001
            links = []
        visited = {target}
        for href in links:
            if len(visited) > max_routes:
                break
            if (urlparse(href).hostname or "") != target_host:
                continue
            if not scope.contains_host(urlparse(href).hostname or ""):
                continue
            if href in visited or href.startswith("javascript:"):
                continue
            visited.add(href)
            r2 = _goto(href)
            if r2 is not None:
                pages.append(_page_obj(page, r2))

        try:
            browser.close()
        except Exception:  # noqa: BLE001
            pass

    # Yakalanan istekleri enjeksiyon noktasina cevir (kapsam ici)
    points: List[InjectionPoint] = []
    for method, url, post in collected:
        host = urlparse(url).hostname or ""
        if not scope.contains_host(host):
            continue
        body = None
        kind = "json"
        if post:
            try:
                body = json.loads(post)
                kind = "json"
            except ValueError:
                body = dict(parse_qsl(post, keep_blank_values=True))
                kind = "form"
        points.extend(_points_from_request(method, url, body, kind, "browser"))

    say("Browser render bitti: {p} sayfa, {r} istek yakalandi.".format(
        p=len(pages), r=len(collected)))
    return pages, _dedupe(points)

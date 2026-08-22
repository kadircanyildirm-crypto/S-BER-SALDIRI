"""
scanner/crawler.py - Hedefi gezip (crawl) test edilecek girdi noktalarini kesfeder.

- Sayfalari ziyaret eder, bag(link)lari izler (yalnizca kapsam icinde).
- <form> etiketlerini ve URL query parametrelerini toplar.
- Her parametre/alan icin bir InjectionPoint uretir.
Derinlik ve sayfa sayisi sinirlidir (asiri istek uretmemek icin).
"""
from __future__ import annotations

from collections import deque
from typing import Dict, List, Set, Tuple
from urllib.parse import parse_qsl, urljoin, urlparse, urlencode, urlunparse

from bs4 import BeautifulSoup

from .http_client import Client
from .models import InjectionPoint, Page


def _same_host(a: str, b: str) -> bool:
    return (urlparse(a).hostname or "") == (urlparse(b).hostname or "")


def _normalize(url: str) -> str:
    """Fragment (#...) at, izlenebilir temiz bir URL dondur."""
    p = urlparse(url)
    return urlunparse((p.scheme, p.netloc, p.path or "/", p.params, p.query, ""))


class Crawler:
    def __init__(self, client: Client, max_pages: int = 60, max_depth: int = 3) -> None:
        self.client = client
        self.max_pages = max_pages
        self.max_depth = max_depth
        self.pages: List[Page] = []
        self.injection_points: List[InjectionPoint] = []
        self._seen_pages: Set[str] = set()
        self._seen_ips: Set[str] = set()

    def _add_page(self, resp) -> None:
        cookies = []
        for c in resp.raw.cookies:
            cookies.append({
                "name": c.name,
                "secure": bool(c.secure),
                "httponly": bool(c._rest.get("HttpOnly") or c._rest.get("httponly")),
                "samesite": (c._rest.get("SameSite") or c._rest.get("samesite") or ""),
            })
        self.pages.append(Page(
            url=resp.url, status=resp.status, headers=resp.headers,
            body=resp.text, cookies=cookies, elapsed=resp.elapsed,
        ))

    def _register_query_ip(self, url: str) -> None:
        p = urlparse(url)
        q = dict(parse_qsl(p.query, keep_blank_values=True))
        if not q:
            return
        base = urlunparse((p.scheme, p.netloc, p.path, "", "", ""))
        for name in q:
            key = "GET|" + base + "|" + name
            if key in self._seen_ips:
                continue
            self._seen_ips.add(key)
            self.injection_points.append(InjectionPoint(
                method="GET", url=base, params=dict(q), param=name,
                where="query", source="URL query",
            ))

    def _register_form(self, page_url: str, form) -> None:
        action = form.get("action") or page_url
        action = _normalize(urljoin(page_url, action))
        method = (form.get("method") or "GET").upper()
        fields: Dict[str, str] = {}
        for inp in form.find_all(["input", "textarea", "select"]):
            name = inp.get("name")
            if not name:
                continue
            value = inp.get("value") or ""
            itype = (inp.get("type") or "text").lower()
            if itype in ("submit", "button", "image", "reset"):
                continue
            # Tarama icin makul varsayilan degerler.
            if not value:
                value = {"email": "test@example.com", "password": "Test1234!",
                         "number": "1"}.get(itype, "test")
            fields[name] = value
        if not fields:
            return
        where = "query" if method == "GET" else "body"
        for name in fields:
            key = method + "|" + action + "|" + name
            if key in self._seen_ips:
                continue
            self._seen_ips.add(key)
            self.injection_points.append(InjectionPoint(
                method=method, url=action, params=dict(fields), param=name,
                where=where, source="form",
            ))

    def crawl(self, start_url: str) -> Tuple[List[Page], List[InjectionPoint]]:
        start_url = _normalize(start_url)
        queue: deque = deque([(start_url, 0)])
        self._seen_pages.add(start_url)
        # Baslangic URL'sinin kendi query parametrelerini de kaydet.
        self._register_query_ip(start_url)

        while queue and len(self.pages) < self.max_pages:
            url, depth = queue.popleft()
            try:
                resp = self.client.get(url, allow_redirects=False)
            except Exception:  # noqa: BLE001  (kapsam disi / ag hatasi vs.)
                continue

            # Kapsam ici bir yonlendirmeyi elle takip et.
            if resp.status in (301, 302, 303, 307, 308):
                loc = resp.headers.get("Location", "")
                if loc:
                    nxt = _normalize(urljoin(url, loc))
                    if _same_host(nxt, start_url) and nxt not in self._seen_pages \
                            and self.client.scope.contains_host(urlparse(nxt).hostname or ""):
                        self._seen_pages.add(nxt)
                        queue.append((nxt, depth))
                continue

            self._add_page(resp)

            ctype = resp.headers.get("Content-Type", "")
            if "html" not in ctype.lower():
                continue

            soup = BeautifulSoup(resp.text, "html.parser")

            for form in soup.find_all("form"):
                self._register_form(url, form)

            if depth >= self.max_depth:
                continue

            for a in soup.find_all("a", href=True):
                nxt = _normalize(urljoin(url, a["href"]))
                if not nxt.startswith(("http://", "https://")):
                    continue
                if not _same_host(nxt, start_url):
                    continue
                if not self.client.scope.contains_host(urlparse(nxt).hostname or ""):
                    continue
                # Yeni query parametreleri iceren bagi da not al.
                self._register_query_ip(nxt)
                if nxt not in self._seen_pages:
                    self._seen_pages.add(nxt)
                    queue.append((nxt, depth + 1))

        return self.pages, self.injection_points

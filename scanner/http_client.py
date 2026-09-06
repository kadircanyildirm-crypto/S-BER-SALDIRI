"""
scanner/http_client.py - Kapsam-zorunlu, hiz-sinirli HTTP istemcisi.

Her istek scope.assert_url()'den gecer: kapsam disi hedefe ISTEK GONDERILMEZ.
Istekler arasinda kucuk bir gecikme (rate limit) uygulanir; boylece hedef
sel altinda kalmaz (DoS'tan kacinilir). Yonlendirmeler otomatik takip
edilmez; kararlari check'ler verir (ornegin open redirect tespiti icin).
"""
from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Dict, Optional

import requests
from requests.structures import CaseInsensitiveDict

from .models import InjectionPoint
from .scope import Scope

USER_AGENT = "EtikSiberLab-Scanner/1.0 (+authorized-testing-only)"


@dataclass
class Response:
    """requests.Response'un tarayici icin sadelestirilmis hali + zamanlama."""
    status: int
    headers: Dict[str, str]
    text: str
    elapsed: float
    url: str
    raw: requests.Response


class Client:
    def __init__(self, scope: Scope, delay: float = 0.3, timeout: float = 12.0,
                 verify_tls: bool = True, max_bytes: int = 500_000) -> None:
        self.scope = scope
        self.delay = delay
        self.timeout = timeout
        self.verify_tls = verify_tls
        self.max_bytes = max_bytes
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": USER_AGENT})
        self.request_count = 0
        self._last_ts = 0.0

    def _throttle(self) -> None:
        now = time.perf_counter()
        wait = self.delay - (now - self._last_ts)
        if wait > 0:
            time.sleep(wait)
        self._last_ts = time.perf_counter()

    def request(self, method: str, url: str,
                params: Optional[Dict[str, str]] = None,
                data: Optional[Dict[str, str]] = None,
                headers: Optional[Dict[str, str]] = None,
                allow_redirects: bool = False) -> Response:
        # ETIK KILIT: kapsam disi ise buradan oteye gecemez.
        self.scope.assert_url(url)
        self._throttle()
        start = time.perf_counter()
        resp = self.session.request(
            method.upper(), url, params=params, data=data, headers=headers,
            timeout=self.timeout, allow_redirects=allow_redirects,
            verify=self.verify_tls,
        )
        elapsed = time.perf_counter() - start
        self.request_count += 1
        text = resp.text
        if len(text) > self.max_bytes:
            text = text[: self.max_bytes]
        return Response(
            status=resp.status_code,
            headers=CaseInsensitiveDict(resp.headers),
            text=text,
            elapsed=elapsed,
            url=resp.url,
            raw=resp,
        )

    def get(self, url: str, params: Optional[Dict[str, str]] = None,
            allow_redirects: bool = False) -> Response:
        return self.request("GET", url, params=params,
                            allow_redirects=allow_redirects)

    def post(self, url: str, data: Optional[Dict[str, str]] = None,
             allow_redirects: bool = False) -> Response:
        return self.request("POST", url, data=data,
                            allow_redirects=allow_redirects)

    def send_injection(self, ip: InjectionPoint, value: str) -> Response:
        """Bir enjeksiyon noktasina 'value' koyup istegi gonderir."""
        payload = ip.with_value(value)
        return self._send_body(ip, payload)

    def baseline(self, ip: InjectionPoint) -> Response:
        """Enjeksiyon noktasinin degistirilmemis (taban) cevabini alir."""
        return self._send_body(ip, ip.params)

    def _send_body(self, ip: InjectionPoint, payload: Dict[str, str]) -> Response:
        if ip.where == "query":
            return self.request(ip.method, ip.url, params=payload)
        # Body: modern API'ler icin JSON, klasik formlar icin urlencoded.
        if getattr(ip, "body_kind", "form") == "json":
            return self.request_json(ip.method, ip.url, payload)
        return self.request(ip.method, ip.url, data=payload)

    def request_json(self, method: str, url: str,
                     body: Dict[str, str]) -> Response:
        """JSON govdeli istek (API endpoint'leri icin)."""
        self.scope.assert_url(url)
        self._throttle()
        start = time.perf_counter()
        resp = self.session.request(
            method.upper(), url, json=body, timeout=self.timeout,
            allow_redirects=False, verify=self.verify_tls,
        )
        elapsed = time.perf_counter() - start
        self.request_count += 1
        text = resp.text
        if len(text) > self.max_bytes:
            text = text[: self.max_bytes]
        return Response(status=resp.status_code,
                        headers=CaseInsensitiveDict(resp.headers),
                        text=text, elapsed=elapsed, url=resp.url, raw=resp)

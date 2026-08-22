"""
lab/range.py - SIBER POLIGON ORKESTRATORU.

Tum bilerek-acik hedef servislerini localhost'ta ayri portlarda baslatir:
  http://127.0.0.1:5000  webapp   (SQLi/XSS/SSRF/XXE/IDOR/deser...)
  http://127.0.0.1:5001  auth     (brute/spray/stuffing/MFA/session)
  http://127.0.0.1:5002  internal (SSRF hedefi + sahte cloud metadata/IAM)

Kapali devre: yalnizca 127.0.0.1'e baglanir.

Kullanim:
  python -m lab.range           # poligonu baslat, acik tut (Ctrl+C ile durdur)
  from lab.range import start_range; servers = start_range()  # programatik
"""
from __future__ import annotations

import threading
import time
from typing import List

import requests
from werkzeug.serving import make_server

from lab.services.auth_service import create_app as auth_app
from lab.services.internal_service import create_app as internal_app
from lab.vulnerable_app import create_app as web_app

TARGETS = [
    ("webapp", "127.0.0.1", 5000, web_app),
    ("auth", "127.0.0.1", 5001, auth_app),
    ("internal", "127.0.0.1", 5002, internal_app),
]


class _Server(threading.Thread):
    def __init__(self, host, port, app):
        super().__init__(daemon=True)
        self._srv = make_server(host, port, app, threaded=True)
        self.host, self.port = host, port

    def run(self):
        self._srv.serve_forever()

    def shutdown(self):
        self._srv.shutdown()


def start_range(wait: bool = True) -> List[_Server]:
    """Tum hedefleri baslatir; hazir olunca sunucu listesini dondurur."""
    servers = []
    for name, host, port, factory in TARGETS:
        srv = _Server(host, port, factory())
        srv.start()
        servers.append(srv)
    if wait:
        for name, host, port, _ in TARGETS:
            url = "http://{h}:{p}/".format(h=host, p=port)
            for _ in range(50):
                try:
                    requests.get(url, timeout=1)
                    break
                except requests.RequestException:
                    time.sleep(0.1)
    return servers


def stop_range(servers: List[_Server]) -> None:
    for s in servers:
        try:
            s.shutdown()
        except Exception:  # noqa: BLE001
            pass


def main() -> int:
    print("=" * 56)
    print("  SIBER POLIGON baslatiliyor (kapali devre, 127.0.0.1)")
    print("=" * 56)
    servers = start_range()
    for name, host, port, _ in TARGETS:
        print("  [+] {n:<9} http://{h}:{p}".format(n=name, h=host, p=port))
    print("\nPoligon hazir. Saldiri icin: python redteam.py list")
    print("Durdurmak icin Ctrl+C.")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\nPoligon durduruluyor...")
        stop_range(servers)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

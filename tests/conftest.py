"""
tests/conftest.py - Ortak pytest fiksturleri.

Kapali devre: tum sunucular 127.0.0.1'de, efemeral (0) portta baslar; dis
sisteme dokunulmaz. Agir taramalar bir kez calisir (session-scoped) ve tekrar
tekrar kullanilir.
"""
from __future__ import annotations

import os
import sys
import threading
import time

import pytest

# Proje kokunu import yoluna ekle (pytest hangi dizinden calisirsa calissin).
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import requests
from werkzeug.serving import make_server

from lab.vulnerable_app import create_app
from scanner.checks import ScanContext, checks_by_id
from scanner.crawler import Crawler
from scanner.http_client import Client
from scanner.oob import OOBListener
from scanner.scope import Scope


def _wait_ready(base: str, tries: int = 50) -> None:
    for _ in range(tries):
        try:
            requests.get(base + "/", timeout=1)
            return
        except requests.RequestException:
            time.sleep(0.1)


@pytest.fixture(scope="session")
def demo_server():
    """Bilerek-acik demo hedefini efemeral portta baslatir (kapali devre)."""
    srv = make_server("127.0.0.1", 0, create_app(), threaded=True)
    port = srv.server_address[1]
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    base = "http://127.0.0.1:{}".format(port)
    _wait_ready(base)
    yield base
    srv.shutdown()


@pytest.fixture(scope="session")
def scope():
    return Scope(["127.0.0.1", "localhost"])


@pytest.fixture(scope="session")
def crawl(demo_server, scope):
    """Demo hedefi bir kez gezer; sonuc tum DAST testlerinde paylasilir."""
    client = Client(scope, delay=0.0, timeout=8.0)
    pages, ips = Crawler(client, max_pages=40, max_depth=3).crawl(demo_server)
    return {"client": client, "pages": pages, "ips": ips, "target": demo_server}


@pytest.fixture(scope="session")
def oob():
    """Kor SSRF/XXE tespiti icin yerel OOB dinleyicisi (127.0.0.1)."""
    listener = OOBListener(host="127.0.0.1", port=0).start()
    yield listener
    listener.stop()


@pytest.fixture
def make_ctx(crawl):
    """Paylasilan gezinme uzerinden istege bagli OOB'li ScanContext uretir."""
    def _make(oob=None):
        return ScanContext(
            client=crawl["client"], target=crawl["target"],
            pages=crawl["pages"], injection_points=crawl["ips"], oob=oob,
        )
    return _make


@pytest.fixture
def checks_map():
    return checks_by_id()


@pytest.fixture(scope="session")
def lab_range():
    """Poligonu (webapp:5000/auth:5001/internal:5002) bir kez ayaga kaldirir."""
    from lab.range import start_range, stop_range
    servers = start_range()
    yield servers
    stop_range(servers)

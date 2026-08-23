"""
tests/test_dast_extra.py - Ana demo hedefinin yuzeyi disinda kalan kontrol
siniflarini (kapsam tamamlayici) kanitlar.

Her kontrol, lab/coverage_targets.py icindeki GERCEKTEN zayif bir uce karsi
kendi id'siyle bulgu uretmelidir. Boylece 36 kontrolun tamami en az bir gercek
pozitifle test edilmis olur. Hepsi kapali devre (127.0.0.1), hizli calisir.
"""
from __future__ import annotations

import threading
import time

import pytest
import requests
from werkzeug.serving import make_server

from lab.coverage_targets import create_app
from scanner.checks import ScanContext, checks_by_id
from scanner.crawler import Crawler
from scanner.http_client import Client
from scanner.models import InjectionPoint
from scanner.scope import Scope


@pytest.fixture(scope="module")
def cov():
    """Kapsam tamamlayici hedefi baslatir ve bir kez gezer."""
    srv = make_server("127.0.0.1", 0, create_app(), threaded=True)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = "http://127.0.0.1:{}".format(port)
    for _ in range(50):
        try:
            requests.get(base + "/", timeout=1)
            break
        except requests.RequestException:
            time.sleep(0.1)
    client = Client(Scope(["127.0.0.1", "localhost"]), delay=0.0, timeout=8.0)
    pages, ips = Crawler(client, max_pages=40, max_depth=3).crawl(base)
    yield {"base": base, "port": port, "client": client, "pages": pages, "ips": ips}
    srv.shutdown()


def _ctx(cov, target=None, ips=None):
    return ScanContext(
        client=cov["client"], target=target or cov["base"], pages=cov["pages"],
        injection_points=ips if ips is not None else cov["ips"], oob=None)


# Gezinme (crawl) uzerinden kendi ucuyla tetiklenen kontroller.
CRAWL_CHECKS = [
    "cookies", "info", "cors", "dirlisting", "graphql", "exposure",
    "js_secrets", "jwt", "defaultcreds", "methods",
    "nosqli", "ldapi", "xpathi", "crlf",
]


@pytest.mark.parametrize("cid", CRAWL_CHECKS)
def test_extra_check_detects(cid, cov):
    findings = checks_by_id()[cid].run(_ctx(cov))
    assert findings, "'{}' kapsam hedefinde bulgu uretmedi".format(cid)
    got = sorted({f.check_id for f in findings})
    assert cid in got, "'{}' kendi id'siyle bulgu vermedi (gelen: {})".format(cid, got)


def test_dnsrecon_resolves_localhost(cov):
    # 'localhost' host adiyla: getaddrinfo A/AAAA kaydi doner -> bulgu.
    # Harici DNS gerekmez; kapali-devre offline calisir.
    target = "http://localhost:{}".format(cov["port"])
    findings = checks_by_id()["dnsrecon"].run(_ctx(cov, target=target))
    assert any(f.check_id == "dnsrecon" for f in findings)


def _json_ip(cov, path="/api/profile", method="POST"):
    return InjectionPoint(
        method=method, url=cov["base"] + path, params={"name": "test"},
        param="name", where="body", source="test", body_kind="json")


def test_massassign_detects(cov):
    findings = checks_by_id()["massassign"].run(_ctx(cov, ips=[_json_ip(cov)]))
    assert any(f.check_id == "massassign" for f in findings)


def test_protopollution_detects(cov):
    findings = checks_by_id()["protopollution"].run(_ctx(cov, ips=[_json_ip(cov)]))
    assert any(f.check_id == "protopollution" for f in findings)


def test_all_36_checks_now_have_a_proof():
    # Bu dosya + test_dast.py birlikte 36 kontrolun tamamini kapsar.
    proven_in_dast = {
        "sqli", "cmdi", "ssti", "xss", "stored_xss", "lfi", "openredirect",
        "idor", "idor_auto", "forcedbrowse", "ssrf", "xxe", "hostheader",
        "clickjacking", "csrf", "headers", "tls", "techstack", "portscan",
    }
    proven_here = set(CRAWL_CHECKS) | {"dnsrecon", "massassign", "protopollution"}
    all_ids = set(checks_by_id().keys())
    uncovered = all_ids - proven_in_dast - proven_here
    assert not uncovered, "Hala kanitsiz kontrol var: {}".format(sorted(uncovered))

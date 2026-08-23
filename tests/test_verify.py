"""
tests/test_verify.py - Adversarial dogrulama katmani (--verify) gercek bulguyu
korur ve 'dogrulandi' olarak isaretler.
"""
from __future__ import annotations

import pytest

from scanner.checks import checks_by_id
from scanner.engine import run_scan
from scanner.http_client import Client


@pytest.mark.slow
def test_verify_confirms_real_finding(demo_server, scope):
    client = Client(scope, delay=0.0, timeout=8.0)
    # XSS aktif (deterministik olmayan) bir kontroldur; ikinci turda tekrar
    # etmeli ve 'dogrulandi' isareti almalidir.
    checks = [checks_by_id()["xss"]]
    result = run_scan(client, demo_server, checks=checks, max_pages=40,
                      discover_js=False, browser=False, verify=True)
    xss = [f for f in result.findings if f.check_id == "xss"]
    assert xss, "Dogrulama sonrasi gercek XSS bulgusu elenmemeli"
    assert any("dogrulandi" in f.confidence for f in xss), \
        "Tekrar eden bulgu 'dogrulandi' olarak isaretlenmeli"

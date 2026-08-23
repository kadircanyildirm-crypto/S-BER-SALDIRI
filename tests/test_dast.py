"""
tests/test_dast.py - DAST kontrollerinin bilerek-acik demo hedefinde GERCEKTEN
zafiyet tespit ettigini dogrular (simulasyon degil).

Hizli check'ler isaretsiz kosar; agir (zaman-temelli / genis) check'ler
'slow' ile isaretlidir:  pytest -m "not slow"  ile atlanabilir.
"""
from __future__ import annotations

import pytest

# Demo hedefte (SQLite tabanli) guvenilir sekilde bulgu ureten hizli kontroller.
FAST_CHECKS = [
    "xss", "ssti", "lfi", "idor", "idor_auto", "openredirect",
    "forcedbrowse", "csrf", "headers", "clickjacking", "tls",
    "techstack", "hostheader",
]

# Kor SSRF/XXE: OOB dinleyicisi gerektirir.
OOB_CHECKS = ["ssrf", "xxe"]

# Agir kontroller ve beklenen asgari ciddiyet (None = ciddiyet zorlanmaz).
SLOW_CHECKS = {
    "sqli": ("Critical", "High"),
    "cmdi": ("Critical",),
    "stored_xss": None,
    "portscan": None,
}


@pytest.mark.parametrize("cid", FAST_CHECKS)
def test_fast_check_detects(cid, make_ctx, checks_map):
    findings = checks_map[cid].run(make_ctx(oob=None))
    assert findings, "'{}' kontrolu demo hedefte bulgu uretmedi".format(cid)
    assert any(f.check_id == cid for f in findings), \
        "'{}' kendi check_id'siyle bulgu dondurmedi".format(cid)


@pytest.mark.parametrize("cid", OOB_CHECKS)
def test_oob_check_detects(cid, make_ctx, checks_map, oob):
    findings = checks_map[cid].run(make_ctx(oob=oob))
    assert findings, "'{}' (OOB) demo hedefte bulgu uretmedi".format(cid)
    assert any(f.check_id == cid for f in findings)


@pytest.mark.slow
@pytest.mark.parametrize("cid", list(SLOW_CHECKS))
def test_slow_check_detects(cid, make_ctx, checks_map):
    findings = checks_map[cid].run(make_ctx(oob=None))
    assert findings, "'{}' kontrolu bulgu uretmedi".format(cid)
    expected_sev = SLOW_CHECKS[cid]
    if expected_sev:
        assert any(f.severity in expected_sev for f in findings), \
            "'{}' beklenen ciddiyette ({}) bulgu vermedi".format(cid, expected_sev)


@pytest.mark.slow
def test_full_scan_golden_baseline(demo_server, scope, oob):
    """Butunsel karakterizasyon: tam tarama beklenen bulgu sinifi kumesini
    uretmeli ve HICBIR kontrol coker/istisna atmamali (engine yutar, ama
    bulgu sayisi bunu yakalar)."""
    from scanner.engine import run_scan
    from scanner.http_client import Client

    client = Client(scope, delay=0.0, timeout=8.0)
    result = run_scan(client, demo_server, oob=oob, max_pages=40, max_depth=3,
                      discover_js=False, browser=False, verify=False)

    found = {f.check_id for f in result.findings}
    expected = {
        "sqli", "cmdi", "ssti", "xss", "stored_xss", "lfi", "openredirect",
        "idor", "idor_auto", "forcedbrowse", "ssrf", "xxe", "hostheader",
        "clickjacking", "csrf", "headers", "tls", "techstack", "portscan",
    }
    missing = expected - found
    assert not missing, "Beklenen bulgu siniflari eksik: {}".format(sorted(missing))
    assert len(result.findings) >= 20
    # Kapali devre: yalnizca kapsam ici hedefe istek gitti (istisna atilmadi).
    assert result.requests_sent > 0

"""
tests/test_webui.py - Web kontrol paneli (webui) testleri.

Etik kilit (yetkisiz tarama reddi), katalog, ve uctan-uca bir DAST/SAST isi
(arka-plan job + sonuc + rapor indirme) dogrulanir. Kapali devre.
"""
from __future__ import annotations

import time

import pytest

from webui.server import create_app


@pytest.fixture()
def client():
    app = create_app()
    app.config["TESTING"] = True
    return app.test_client()


def _wait(client, jid, timeout=90):
    deadline = timeout / 0.25
    n = 0
    while n < deadline:
        j = client.get("/api/job/" + jid).get_json()
        if j["status"] != "running":
            return j
        time.sleep(0.25)
        n += 1
    raise AssertionError("is zaman asimina ugradi: " + jid)


def test_dashboard_serves(client):
    r = client.get("/")
    assert r.status_code == 200
    assert b"Kontrol Paneli" in r.data


def test_catalog_lists_checks_and_modules(client):
    j = client.get("/api/catalog").get_json()
    assert len(j["checks"]) == 44
    assert len(j["modules"]) >= 10
    assert any(m["id"] == "chain" for m in j["modules"])


def test_dast_requires_authorization(client):
    # ETIK KILIT: yetki beyani yoksa (ve demo degilse) tarama baslamaz.
    r = client.post("/api/dast", json={"target": "http://127.0.0.1:1",
                                       "scope": ["127.0.0.1"], "authorized": False})
    assert r.status_code == 403


def test_dast_out_of_scope_target_fails(client):
    r = client.post("/api/dast", json={"target": "http://example.com",
                                       "scope": ["127.0.0.1"], "authorized": True})
    jid = r.get_json()["job_id"]
    job = _wait(client, jid)
    assert job["status"] == "error"
    assert "kapsam" in job["error"].lower()


@pytest.mark.slow
def test_dast_demo_scan_end_to_end(client):
    # Dahili demo hedefine karsi hizli bir check alt kumesiyle gercek tarama.
    r = client.post("/api/dast", json={
        "demo": True, "only": ["headers", "lfi", "openredirect", "clickjacking"],
        "no_oob": True, "delay": 0.0})
    jid = r.get_json()["job_id"]
    job = _wait(client, jid)
    assert job["status"] == "done", job.get("error")
    res = job["result"]
    assert res["findings"], "demo taramasi bulgu uretmeliydi"
    ids = {f["check_id"] for f in res["findings"]}
    assert "lfi" in ids
    # Rapor indirilebilmeli.
    html = client.get("/api/job/" + jid + "/report.html")
    assert html.status_code == 200 and b"<html" in html.data.lower()
    assert client.get("/api/job/" + jid + "/report.json").status_code == 200


def test_sast_scan_end_to_end(client, tmp_path):
    (tmp_path / "vuln.py").write_text(
        'import os\nos.system("ping " + x)\npassword = "supersecret123"\n',
        encoding="utf-8")
    r = client.post("/api/sast", json={"path": str(tmp_path)})
    jid = r.get_json()["job_id"]
    job = _wait(client, jid, timeout=30)
    assert job["status"] == "done", job.get("error")
    ids = {f["check_id"] for f in job["result"]["findings"]}
    assert "sast:py-cmd-ossystem" in ids

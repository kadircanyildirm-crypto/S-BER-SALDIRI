"""
webui/server.py - Kontrol paneli sunucusu (Flask).

CLI ile ayni motoru saran ince bir HTTP katmani:
  POST /api/dast      -> tarama isi baslatir (arka-plan)
  POST /api/sast      -> statik analiz isi
  POST /api/poligon   -> poligon egzersizi isi
  GET  /api/job/<id>            -> is durumu + bulgular (JSON)
  GET  /api/job/<id>/events     -> SSE ile canli ilerleme
  GET  /api/job/<id>/report.<f> -> HTML/JSON/SARIF rapor indir

ETIK: /api/dast yalnizca 'authorized=true' ile calisir; kapsam (scope) zorunlu
ve hedef host kapsam icinde olmali. Sunucu 127.0.0.1'e baglanir (web.py).
"""
from __future__ import annotations

import dataclasses
import os
import threading
import time
from typing import Any, Dict, List
from urllib.parse import urlparse

from flask import Flask, Response, abort, jsonify, request

from scanner.checks import all_checks
from scanner.engine import ScanResult, run_scan
from scanner.http_client import Client
from scanner.oob import OOBListener
from scanner.report import severity_counts, to_html, to_json, to_sarif
from scanner.scope import Scope

from .jobs import JobManager

HERE = os.path.dirname(os.path.abspath(__file__))
MANAGER = JobManager()


# --------------------------------------------------------------------------
# Serilestirme yardimcilari
# --------------------------------------------------------------------------
def _finding_dict(f) -> Dict[str, Any]:
    return dataclasses.asdict(f)


def _serialize_scan(result: ScanResult) -> Dict[str, Any]:
    return {
        "target": result.target,
        "counts": dict(severity_counts(result.findings)),
        "pages_crawled": result.pages_crawled,
        "injection_points": result.injection_points,
        "requests_sent": result.requests_sent,
        "findings": [_finding_dict(f) for f in result.findings],
    }


def _serialize_sast(res) -> Dict[str, Any]:
    return {
        "root": res.root,
        "files_scanned": res.files_scanned,
        "files_skipped": res.files_skipped,
        "counts": dict(severity_counts(res.findings)),
        "findings": [_finding_dict(f) for f in res.findings],
    }


def _serialize_poligon(results) -> List[Dict[str, Any]]:
    out = []
    for module, res in results:
        out.append({
            "id": module.id, "name": module.name, "tier": module.tier,
            "treatment": module.treatment, "success": res.success,
            "note": res.note, "loot": list(res.loot),
            "steps": [{"desc": s.desc, "detail": s.detail} for s in res.steps],
        })
    return out


def _select_checks(only: List[str]):
    checks = all_checks()
    if only:
        wanted = set(only)
        checks = [c for c in checks if c.id in wanted]
    return checks


# --------------------------------------------------------------------------
# Is (job) fonksiyonlari
# --------------------------------------------------------------------------
def _run_dast(progress, opts: Dict[str, Any]) -> Dict[str, Any]:
    demo_srv = None
    oob = None
    try:
        if opts.get("demo"):
            from werkzeug.serving import make_server
            from lab.vulnerable_app import create_app
            demo_srv = make_server("127.0.0.1", 0, create_app(), threaded=True)
            port = demo_srv.server_address[1]
            threading.Thread(target=demo_srv.serve_forever, daemon=True).start()
            target = "http://127.0.0.1:{}".format(port)
            scope = Scope(["127.0.0.1", "localhost"])
            progress("DEMO hedefi baslatildi: " + target)
        else:
            target = opts.get("target", "").strip()
            if not target:
                raise ValueError("Hedef URL gerekli.")
            scope = Scope(opts.get("scope") or [])
            if scope.is_empty():
                raise ValueError("Kapsam (scope) bos olamaz.")
            host = urlparse(target).hostname or ""
            if not scope.contains_host(host):
                raise ValueError("Hedef host '{}' kapsam disi.".format(host))

        client = Client(scope, delay=float(opts.get("delay", 0.2)), timeout=12.0,
                        verify_tls=not opts.get("insecure"))
        if not opts.get("no_oob"):
            try:
                oob = OOBListener(host="127.0.0.1", port=0).start()
            except Exception:  # noqa: BLE001
                oob = None
        checks = _select_checks(opts.get("only") or [])
        result = run_scan(
            client, target, checks=checks, oob=oob,
            max_pages=int(opts.get("max_pages", 40)),
            discover_js=bool(opts.get("discover_js", False)),
            browser=False, verify=bool(opts.get("verify")), progress=progress)
        progress("Tarama bitti: {} bulgu.".format(len(result.findings)))
        return {"view": _serialize_scan(result), "scanresult": result}
    finally:
        if oob is not None:
            try:
                oob.stop()
            except Exception:  # noqa: BLE001
                pass
        if demo_srv is not None:
            demo_srv.shutdown()


def _run_sast(progress, opts: Dict[str, Any]) -> Dict[str, Any]:
    from sast.engine import scan_path
    path = (opts.get("path") or ".").strip()
    if not os.path.exists(path):
        raise ValueError("Yol bulunamadi: " + path)
    progress("Statik analiz basliyor: " + path)
    res = scan_path(path, progress=progress)
    progress("SAST bitti: {} bulgu, {} dosya.".format(
        len(res.findings), res.files_scanned))
    wrapped = ScanResult(target=res.root, findings=res.findings)
    return {"view": _serialize_sast(res), "scanresult": wrapped}


def _run_poligon(progress, opts: Dict[str, Any]) -> Dict[str, Any]:
    from redteam.runner import run_selected
    ids = opts.get("modules")
    if ids in (None, [], "all"):
        ids = None
    results = run_selected(ids, auto_range=True, progress=progress)
    ok = sum(1 for _, r in results if r.success)
    progress("Poligon bitti: {}/{} modul hedefe ulasti.".format(ok, len(results)))
    return {"view": {"modules": _serialize_poligon(results),
                     "ok": ok, "total": len(results)}}


# --------------------------------------------------------------------------
# Flask uygulamasi
# --------------------------------------------------------------------------
def create_app() -> Flask:
    app = Flask(__name__)

    @app.route("/")
    def index():
        with open(os.path.join(HERE, "index.html"), encoding="utf-8") as fh:
            return fh.read()

    @app.route("/api/catalog")
    def catalog():
        from redteam import ALL_MODULES
        return jsonify(
            checks=[{"id": c.id, "name": c.name} for c in all_checks()],
            modules=[{"id": m.id, "name": m.name, "tier": m.tier,
                      "treatment": m.treatment, "desc": m.desc}
                     for m in ALL_MODULES])

    @app.route("/api/dast", methods=["POST"])
    def start_dast():
        body = request.get_json(silent=True) or {}
        # ETIK KILIT: acik yetki beyani olmadan (demo haric) tarama baslamaz.
        if not body.get("demo") and not body.get("authorized"):
            return jsonify(error="Yetki onayi gerekli: yalnizca sahibi oldugunuz "
                                 "ya da YAZILI izniniz olan hedefleri tarayin."), 403
        job = MANAGER.create("dast", meta={"target": body.get("target", "demo")})
        MANAGER.run_async(job, lambda p: _run_dast(p, body))
        return jsonify(job_id=job.id)

    @app.route("/api/sast", methods=["POST"])
    def start_sast():
        body = request.get_json(silent=True) or {}
        job = MANAGER.create("sast", meta={"path": body.get("path", ".")})
        MANAGER.run_async(job, lambda p: _run_sast(p, body))
        return jsonify(job_id=job.id)

    @app.route("/api/poligon", methods=["POST"])
    def start_poligon():
        body = request.get_json(silent=True) or {}
        job = MANAGER.create("poligon", meta={"modules": body.get("modules")})
        MANAGER.run_async(job, lambda p: _run_poligon(p, body))
        return jsonify(job_id=job.id)

    @app.route("/api/job/<jid>")
    def job_status(jid):
        job = MANAGER.get(jid)
        if job is None:
            abort(404)
        view = None
        if job.status == "done" and isinstance(job.result, dict):
            view = job.result.get("view")
        return jsonify(id=job.id, kind=job.kind, status=job.status,
                       error=job.error, progress=job.progress, result=view)

    @app.route("/api/job/<jid>/events")
    def job_events(jid):
        def stream():
            last = 0
            while True:
                job = MANAGER.get(jid)
                if job is None:
                    yield "event: error\ndata: bilinmeyen is\n\n"
                    return
                chunk = job.progress[last:]
                last += len(chunk)
                for line in chunk:
                    yield "data: " + line.replace("\r", " ").replace("\n", " ") + "\n\n"
                if job.status != "running":
                    yield "event: done\ndata: " + job.status + "\n\n"
                    return
                time.sleep(0.3)
        return Response(stream(), mimetype="text/event-stream")

    @app.route("/api/job/<jid>/report.<fmt>")
    def job_report(jid, fmt):
        job = MANAGER.get(jid)
        if job is None or job.status != "done" or not isinstance(job.result, dict):
            abort(404)
        src = job.result.get("scanresult")
        if src is None:
            abort(404)
        if fmt == "html":
            body, ctype = to_html(src), "text/html; charset=utf-8"
        elif fmt == "json":
            body, ctype = to_json(src), "application/json"
        elif fmt == "sarif":
            body, ctype = to_sarif(src), "application/json"
        else:
            abort(404)
        return Response(body, mimetype=ctype, headers={
            "Content-Disposition": "attachment; filename=rapor." + fmt})

    return app

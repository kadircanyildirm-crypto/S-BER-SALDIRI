"""
scanner/oob.py - Out-of-Band (OOB) geri-cagri dinleyicisi.

Kor (blind) SSRF ve XXE tespiti icin kucuk bir yerel HTTP dinleyicisi baslatir.
Her enjeksiyon icin benzersiz bir token uretilir ve hedefe
'http://<oob-host>:<port>/<token>' adresi verdirilir. Hedef sunucu bu adrese
istek atarsa (kor SSRF/XXE), dinleyici token'i kaydeder ve tespit dogrulanir.
Dinleyici, govdede benzersiz bir isaretci dondurur; bu isaretci hedefin
cevabinda gorunurse "in-band" (yansiyan) SSRF de tespit edilir.

NOT: Uzak bir hedefin geri arayabilmesi icin --oob-host, hedeften ERISILEBILIR
bir adres olmali (yerel/staging icin 127.0.0.1 yeterlidir).
"""
from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Dict, List


class _Handler(BaseHTTPRequestHandler):
    def _record(self):
        token = self.path.strip("/").split("/")[0].split("?")[0]
        store: Dict[str, List[dict]] = self.server.hits  # type: ignore[attr-defined]
        store.setdefault(token, []).append({
            "path": self.path,
            "from": self.client_address[0],
            "ua": self.headers.get("User-Agent", ""),
        })
        marker = "OOBMARK-" + token
        body = marker.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        try:
            self.wfile.write(body)
        except OSError:
            pass

    def do_GET(self):   # noqa: N802
        self._record()

    def do_POST(self):  # noqa: N802
        self._record()

    def log_message(self, *args):  # sessiz
        return


class OOBListener:
    def __init__(self, host: str = "127.0.0.1", port: int = 0) -> None:
        self._server = ThreadingHTTPServer((host, port), _Handler)
        self._server.hits = {}  # type: ignore[attr-defined]
        self.host = host
        self.port = self._server.server_address[1]
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def start(self) -> "OOBListener":
        self._thread.start()
        return self

    def stop(self) -> None:
        self._server.shutdown()

    def url_for(self, token: str) -> str:
        return "http://{h}:{p}/{t}".format(h=self.host, p=self.port, t=token)

    def marker_for(self, token: str) -> str:
        return "OOBMARK-" + token

    def was_hit(self, token: str) -> bool:
        return token in self._server.hits  # type: ignore[attr-defined]

    def hits_for(self, token: str):
        return self._server.hits.get(token, [])  # type: ignore[attr-defined]

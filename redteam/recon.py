"""redteam/recon.py - Kesif (recon) — poligon servislerini haritalar."""
from __future__ import annotations

import socket
from typing import Dict
from urllib.parse import urlparse

import requests

from .base import Attack, AttackResult, Step


class Recon(Attack):
    id = "recon"
    name = "Kesif: port tarama + banner + servis haritalama"
    tier = "⚪"
    treatment = "CANLI"
    desc = "Poligon host'unda acik portlari, banner'lari ve servisleri kesfeder."

    def run(self, targets: Dict[str, str]) -> AttackResult:
        r = AttackResult(self.name, success=False)
        ports = sorted({urlparse(u).port for u in targets.values()})
        host = "127.0.0.1"
        open_ports = []
        for port in [21, 22, 80] + ports + [3306, 5432, 8080]:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(0.3)
            try:
                if s.connect_ex((host, port)) == 0:
                    open_ports.append(port)
            finally:
                s.close()
        r.steps.append(Step("Port tarama",
                            "Acik portlar: " + str(open_ports)))
        # Banner + servis kimligi
        for port in open_ports:
            if port not in ports:
                continue
            try:
                resp = requests.get("http://{h}:{p}/".format(h=host, p=port),
                                    timeout=2)
                server = resp.headers.get("Server", "?")
                svc = ""
                try:
                    svc = resp.json().get("service", "")
                except Exception:  # noqa: BLE001
                    svc = "web"
                r.steps.append(Step(
                    "Servis {p}".format(p=port),
                    "Server={s} | servis={svc}".format(s=server, svc=svc)))
                r.loot.append("port {p} -> {svc}".format(p=port, svc=svc or "web"))
            except requests.RequestException:
                pass
        r.success = bool(open_ports)
        r.note = "{n} acik port, {s} servis haritalandi.".format(
            n=len(open_ports), s=len(r.loot))
        return r

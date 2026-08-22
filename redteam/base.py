"""
redteam/base.py - Saldiri modulu tabani.

Her saldiri poligonun hedeflerine (targets sozlugu) karsi calisir ve bir
kill-chain adim listesi + ele gecirilen veri (loot) dondurur.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List

# Poligon hedef adresleri
TARGETS = {
    "webapp": "http://127.0.0.1:5000",
    "auth": "http://127.0.0.1:5001",
    "internal": "http://127.0.0.1:5002",
}


@dataclass
class Step:
    desc: str
    detail: str = ""


@dataclass
class AttackResult:
    name: str
    success: bool
    steps: List[Step] = field(default_factory=list)
    loot: List[str] = field(default_factory=list)
    note: str = ""


class Attack:
    id: str = ""
    name: str = ""
    tier: str = "B"          # ⚪/C/B/A/S
    treatment: str = "CANLI"  # CANLI / EMULASYON / TESPIT / DOKUMAN
    desc: str = ""

    def run(self, targets: Dict[str, str]) -> AttackResult:
        raise NotImplementedError

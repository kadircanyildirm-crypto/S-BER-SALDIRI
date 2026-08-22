"""
scanner/checks/base.py - Check taban sinifi ve tarama baglami (context).
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import List

from ..http_client import Client
from ..models import Finding, InjectionPoint, Page


@dataclass
class ScanContext:
    client: Client
    target: str
    pages: List[Page]
    injection_points: List[InjectionPoint]
    oob: object = None  # OOBListener veya None (kor SSRF/XXE tespiti icin)


class Check:
    """Tum kontroller bundan turer."""
    id: str = ""
    name: str = ""

    def run(self, ctx: ScanContext) -> List[Finding]:
        raise NotImplementedError

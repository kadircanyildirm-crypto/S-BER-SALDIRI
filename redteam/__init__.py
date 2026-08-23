"""
redteam paketi - Poligon egzersiz modulleri kaydi.

Her modul yalnizca poligonun kendi hedeflerine (lab.range) karsi calisir.
Kapali devre; dis sisteme dokunmaz.
"""
from __future__ import annotations

from typing import List

from .base import Attack
from .recon import Recon
from .auth_attacks import (
    BruteForce,
    CredStuffing,
    MfaBypass,
    PasswordSpray,
    SessionHijack,
)
from .web_attacks import DeserRce, SqliDbDump
from .ssrf_chain import SsrfCloudTakeover
from .chain import ChainScenario

#: Katalog sirasi (kesif -> kimlik -> web -> zincir)
ALL_MODULES: List[Attack] = [
    Recon(),
    BruteForce(),
    PasswordSpray(),
    CredStuffing(),
    MfaBypass(),
    SessionHijack(),
    SqliDbDump(),
    DeserRce(),
    SsrfCloudTakeover(),
    ChainScenario(),
]


def by_id(module_id: str):
    for m in ALL_MODULES:
        if m.id == module_id:
            return m
    return None


__all__ = ["ALL_MODULES", "by_id", "Attack"]

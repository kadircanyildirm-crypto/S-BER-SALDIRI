"""
redteam/runner.py - Poligon egzersiz calistiricisi.

Poligonu (lab.range) baslatir, secili modulleri hedeflere karsi calistirir ve
adim adim (kill-chain) rapor uretir. Kapali devre.
"""
from __future__ import annotations

from typing import List, Optional, Tuple

from . import ALL_MODULES, by_id
from .base import TARGETS, Attack, AttackResult


def run_selected(module_ids: Optional[List[str]] = None,
                 auto_range: bool = True,
                 progress=print) -> List[Tuple[Attack, AttackResult]]:
    if module_ids:
        modules = [m for m in (by_id(x) for x in module_ids) if m]
    else:
        modules = list(ALL_MODULES)

    servers = None
    if auto_range:
        from lab.range import start_range
        progress("Poligon baslatiliyor (kapali devre, 127.0.0.1)...")
        servers = start_range()
        progress("Poligon hazir.\n")

    results: List[Tuple[Attack, AttackResult]] = []
    try:
        for m in modules:
            try:
                res = m.run(TARGETS)
            except Exception as exc:  # noqa: BLE001
                res = AttackResult(m.name, False, note="hata: " + repr(exc))
            results.append((m, res))
    finally:
        if servers:
            from lab.range import stop_range
            stop_range(servers)
    return results


def format_result(index: int, module: Attack, res: AttackResult) -> str:
    line = "=" * 62
    out = []
    out.append(line)
    out.append("[{i}] ({t}/{tr}) {name}".format(
        i=index, t=module.tier, tr=module.treatment, name=module.name))
    out.append(line)
    if module.desc:
        out.append("Amac: " + module.desc)
    durum = "BASARILI" if res.success else "basarisiz"
    out.append("Sonuc: " + durum)
    for s in res.steps:
        out.append("  -> " + s.desc + (": " + s.detail if s.detail else ""))
    if res.loot:
        out.append("  Ele gecirilen:")
        for lt in res.loot:
            out.append("     * " + lt)
    if res.note:
        out.append("  Not: " + res.note)
    return "\n".join(out)


def summary(results: List[Tuple[Attack, AttackResult]]) -> str:
    ok = sum(1 for _, r in results if r.success)
    return ("#" * 62 + "\n"
            "OZET: {ok}/{total} modul hedefe ulasti.\n".format(
                ok=ok, total=len(results)) +
            "Her modul poligonun kendi hedefine karsi calisti (kapali devre).\n"
            + "#" * 62)

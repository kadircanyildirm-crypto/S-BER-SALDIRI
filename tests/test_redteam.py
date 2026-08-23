"""
tests/test_redteam.py - Poligon egzersiz modullerinin kapali-devre hedeflere
karsi gercekten hedefe ulastigini dogrular.

Modul kosumlari poligonu (lab.range) gerektirdiginden 'slow' isaretlidir.
Katalog dogrulamalari hizlidir.
"""
from __future__ import annotations

import pytest

from redteam import ALL_MODULES, by_id
from redteam.runner import run_selected

MODULE_IDS = [m.id for m in ALL_MODULES]


def test_catalog_registers_all_modules():
    ids = {m.id for m in ALL_MODULES}
    # Zincir senaryosu kataloga bagli olmali.
    assert "chain" in ids
    assert by_id("chain") is not None
    assert len(ALL_MODULES) >= 10
    # Kimlikler benzersiz olmali.
    assert len(ids) == len(ALL_MODULES)


@pytest.mark.slow
@pytest.mark.parametrize("mid", MODULE_IDS)
def test_module_reaches_target(mid, lab_range):
    results = run_selected([mid], auto_range=False, progress=lambda _m: None)
    assert len(results) == 1
    _module, res = results[0]
    assert res.success, "'{}' hedefe ulasamadi: {}".format(mid, res.note)


@pytest.mark.slow
def test_chain_is_full_six_stage_killchain(lab_range):
    results = run_selected(["chain"], auto_range=False, progress=lambda _m: None)
    _module, res = results[0]
    assert res.success
    # 6 asama: kesif -> erisim -> yetki -> pivot -> toplama -> cikarma.
    assert len(res.steps) == 6, "Beklenen 6 asama, gelen {}".format(len(res.steps))
    # foothold + admin token + DB kaydi + IAM = en az 4 ele-gecirme.
    assert len(res.loot) >= 4


@pytest.mark.slow
def test_session_hijack_uses_seeded_admin_session(lab_range):
    # Poligon canli admin oturumu seed ettiginden tek basina da calismali.
    results = run_selected(["session-hijack"], auto_range=False,
                           progress=lambda _m: None)
    _module, res = results[0]
    assert res.success
    assert res.loot

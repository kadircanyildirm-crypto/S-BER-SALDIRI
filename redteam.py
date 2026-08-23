"""
redteam.py - SIBER POLIGON EGZERSIZ ARACI (CLI)

Poligonun (lab.range) kendi bilerek-acik hedeflerine karsi egzersiz modullerini
calistirir. Kapali devre: yalnizca 127.0.0.1, dis sisteme dokunmaz.

Kullanim:
  python redteam.py list                 # katalogu listele
  python redteam.py run recon            # tek modul
  python redteam.py run spray ssrf-pivot # birden cok modul
  python redteam.py run all              # tum katalog

ETIK: Bu arac yalnizca kendi poligonuna karsi egzersiz icindir.
"""
from __future__ import annotations

import sys

# Windows konsollari (cp1254 vb.) katalogdaki Unicode isaretleri basamaz;
# cikti akislarini UTF-8'e cevir (destekleyen surumlerde sessizce gecerli).
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8")  # Python 3.7+
    except (AttributeError, ValueError):
        pass

from redteam import ALL_MODULES
from redteam.runner import format_result, run_selected, summary


def cmd_list() -> int:
    print("\nPoligon egzersiz katalogu:\n")
    print("  {:<14} {:<4} {:<10} {}".format("ID", "Sev", "Tur", "Ad"))
    print("  " + "-" * 70)
    for m in ALL_MODULES:
        print("  {:<14} {:<4} {:<10} {}".format(m.id, m.tier, m.treatment, m.name))
    print("\nCalistir: python redteam.py run <id> | run all\n")
    return 0


def cmd_run(args) -> int:
    if not args:
        print("Kullanim: python redteam.py run <id ...> | run all")
        return 2
    ids = None if args == ["all"] else args
    banner = (
        "=" * 62 + "\n"
        "  SIBER POLIGON EGZERSIZI (kapali devre, 127.0.0.1)\n"
        + "=" * 62)
    print(banner)
    results = run_selected(ids, auto_range=True, progress=lambda m: print("  " + m))
    for i, (module, res) in enumerate(results, 1):
        print("\n" + format_result(i, module, res))
    print("\n" + summary(results))
    high = sum(1 for _, r in results if r.success)
    return 0 if high >= 0 else 1


def main(argv=None) -> int:
    argv = argv if argv is not None else sys.argv[1:]
    if not argv or argv[0] in ("-h", "--help", "help"):
        print(__doc__)
        return 0
    if argv[0] == "list":
        return cmd_list()
    if argv[0] == "run":
        return cmd_run(argv[1:])
    print("Bilinmeyen komut: " + argv[0] + " (list | run)")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())

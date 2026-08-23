"""
sast.py - STATIK KAYNAK KOD GUVENLIK TARAYICISI (SAST)  |  CLI
=============================================================
Bir GitHub reposunu ya da yerel klasoru CALISTIRMADAN okuyup tehlikeli kod
desenlerini (SQLi, komut enjeksiyonu, SSTI, zayif kripto, sabit kodlanmis
sirlar, yanlis yapilandirma...) bulur. DAST'i tamamlar: SAST kodda bulur,
DAST calisirken dogrular.

ETIK: Yalnizca SAHIBI oldugunuz ya da izniniz olan kodu tarayin.

Kullanim:
  python sast.py .                         # bulundugunuz klasoru tara
  python sast.py C:/yol/projem             # yerel klasor
  python sast.py https://github.com/kullanici/repo   # klonlayip tara
  python sast.py . --json rapor.json --html rapor.html
  python sast.py . --min-severity High     # yalnizca High+ bulgulari goster

Cikis kodu: Critical/High bulgu varsa 1 (CI icin), yoksa 0.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys

# Windows konsollari (cp1254 vb.) hedeften gelen Unicode icerigi basamayabilir;
# cikti akislarini UTF-8'e cevir (destekleyen surumlerde sessizce gecerli).
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8")  # Python 3.7+
    except (AttributeError, ValueError):
        pass
import tempfile
from dataclasses import asdict

from sast.engine import scan_path
from scanner.engine import ScanResult
from scanner.models import SEVERITY_ORDER
from scanner.report import to_html, to_sarif

SEV_THRESHOLD = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}


def _is_url(s: str) -> bool:
    return s.startswith(("http://", "https://", "git@")) or s.endswith(".git")


def _clone(url: str) -> str:
    dest = os.path.join(tempfile.mkdtemp(prefix="sast_clone_"), "repo")
    print("Repo klonlaniyor (sig, --depth 1): " + url)
    try:
        subprocess.run(["git", "clone", "--depth", "1", url, dest],
                       check=True, capture_output=True, text=True, timeout=300)
    except FileNotFoundError:
        raise SystemExit("HATA: 'git' bulunamadi. Once repoyu elle klonlayip yerel "
                         "yolu verin.")
    except subprocess.CalledProcessError as exc:
        raise SystemExit("HATA: klonlama basarisiz: " + (exc.stderr or "")[:300])
    return dest


def _console(result, min_sev: str) -> str:
    thr = SEV_THRESHOLD.get(min_sev, 4)
    shown = [f for f in result.findings if SEVERITY_ORDER.get(f.severity, 9) <= thr]
    lines = []
    a = lines.append
    a("=" * 70)
    a("SAST RAPORU - " + result.root)
    a("=" * 70)
    from collections import Counter
    c = Counter(f.severity for f in result.findings)
    a("Taranan dosya: {s} | Atlanan: {k}".format(s=result.files_scanned,
                                                  k=result.files_skipped))
    a("Bulgular: " + (", ".join("{s}={n}".format(s=s, n=c[s])
                                for s in SEVERITY_ORDER if c[s]) or "yok"))
    if min_sev != "Info":
        a("(Gosterilen: {ms}+ ; toplam {t}, gosterilen {g})".format(
            ms=min_sev, t=len(result.findings), g=len(shown)))
    a("-" * 70)
    for i, f in enumerate(shown, 1):
        a("")
        a("[{i}] ({sev}/{conf}) {title}".format(
            i=i, sev=f.severity, conf=f.confidence, title=f.title))
        a("    Yer   : " + f.url)
        if f.cwe:
            a("    CWE   : " + f.cwe)
        a("    Kanit : " + f.evidence)
        a("    Cozum : " + f.remediation)
    a("")
    a("=" * 70)
    a("Not: SAST desen-tabanlidir; her bulgu elle dogrulanmali (yanlis-pozitif olabilir).")
    return "\n".join(lines)


def _json(result) -> str:
    from collections import Counter
    data = {
        "root": result.root,
        "summary": {
            "files_scanned": result.files_scanned,
            "files_skipped": result.files_skipped,
            "total_findings": len(result.findings),
            "severity_counts": dict(Counter(f.severity for f in result.findings)),
        },
        "findings": [asdict(f) for f in result.findings],
    }
    return json.dumps(data, indent=2, ensure_ascii=False)


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("target", help="Yerel klasor yolu veya git URL")
    p.add_argument("--json", default=None)
    p.add_argument("--html", default=None)
    p.add_argument("--sarif", default=None,
                   help="SARIF cikti (GitHub code-scanning / CI)")
    p.add_argument("--min-severity", default="Info",
                   choices=["Critical", "High", "Medium", "Low", "Info"])
    args = p.parse_args(argv)

    root = _clone(args.target) if _is_url(args.target) else args.target
    if not os.path.isdir(root):
        print("HATA: klasor bulunamadi: " + root)
        return 2

    print("SAST taramasi basliyor: " + root)
    result = scan_path(root, progress=lambda m: print("  - " + m))
    print("\n" + _console(result, args.min_severity))

    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            fh.write(_json(result))
        print("JSON rapor yazildi: " + args.json)
    if args.html or args.sarif:
        sr = ScanResult(target=root + " (SAST)", findings=result.findings,
                        pages_crawled=result.files_scanned, injection_points=0,
                        requests_sent=0)
        if args.html:
            with open(args.html, "w", encoding="utf-8") as fh:
                fh.write(to_html(sr))
            print("HTML rapor yazildi: " + args.html)
        if args.sarif:
            with open(args.sarif, "w", encoding="utf-8") as fh:
                fh.write(to_sarif(sr))
            print("SARIF rapor yazildi: " + args.sarif)

    high = sum(1 for f in result.findings if f.severity in ("Critical", "High"))
    return 1 if high else 0


if __name__ == "__main__":
    raise SystemExit(main())

"""
scanner/sca.py - Yazilim Bilesen Analizi (SCA / dependency audit).

Bir proje klasorunde kilit dosyalarini tespit eder ve bilinen zafiyetli
bagimliliklari bulur:
  - package-lock.json / package.json  -> `npm audit --json`
  - requirements.txt                  -> `pip-audit` (varsa)
Bulgular scanner.models.Finding olarak dondurulur (tek raporda birlesir).
"""
from __future__ import annotations

import json
import os
import subprocess
from typing import List

from .models import Finding

_SEV_MAP = {"critical": "Critical", "high": "High", "moderate": "Medium",
            "medium": "Medium", "low": "Low", "info": "Info"}


def _npm_audit(project_dir: str) -> List[Finding]:
    # shell=True: Windows'ta npm bir .cmd; sabit komut, kullanici girdisi yok.
    try:
        proc = subprocess.run("npm audit --json", cwd=project_dir, shell=True,
                              capture_output=True, text=True, timeout=180)
    except subprocess.SubprocessError as exc:
        return [_note("npm audit calistirilamadi: " + str(exc)[:80])]
    out = proc.stdout or ""
    if not out.strip():
        return [_note("npm bulunamadi veya cikti bos; Node taramasi atlandi.")]
    try:
        data = json.loads(out)
    except ValueError:
        return [_note("npm audit ciktisi ayristirilamadi.")]
    findings: List[Finding] = []
    for name, v in (data.get("vulnerabilities") or {}).items():
        sev = _SEV_MAP.get(str(v.get("severity", "")).lower(), "Low")
        via = v.get("via", [])
        title = ""
        url = ""
        for x in via:
            if isinstance(x, dict):
                title = x.get("title", "")
                url = x.get("url", "")
                break
        fix = v.get("fixAvailable")
        fixtext = ""
        if isinstance(fix, dict):
            fixtext = " -> " + fix.get("name", "") + "@" + fix.get("version", "")
        elif fix is True:
            fixtext = " (npm audit fix)"
        findings.append(Finding(
            check_id="sca:npm", title="Zafiyetli bagimlilik: " + name,
            severity=sev, confidence="Kesin", url=name + " " + v.get("range", ""),
            method="", evidence=(title or "Bilinen zafiyet") + " | etkilenen: "
            + v.get("range", ""),
            detail="Kullanilan Node paketinde bilinen zafiyet.",
            remediation="Guncelleyin" + fixtext + " (dikkat: major yukseltme "
                        "kirilma yapabilir).", cwe="CWE-1104",
            references=[url] if url else []))
    return findings


def _pip_audit(project_dir: str, req: str) -> List[Finding]:
    try:
        proc = subprocess.run('pip-audit -r "' + req + '" --format json',
                              cwd=project_dir, shell=True, capture_output=True,
                              text=True, timeout=180)
    except subprocess.SubprocessError as exc:
        return [_note("pip-audit calistirilamadi: " + str(exc)[:80])]
    if not (proc.stdout or "").strip():
        return [_note("pip-audit yok/cikti bos; Python taramasi atlandi "
                      "(pip install pip-audit).")]
    try:
        data = json.loads(proc.stdout or "[]")
    except ValueError:
        return []
    deps = data.get("dependencies", data) if isinstance(data, dict) else data
    findings: List[Finding] = []
    for dep in deps or []:
        name = dep.get("name", "?")
        ver = dep.get("version", "")
        for vuln in dep.get("vulns", []) or []:
            fix = ", ".join(vuln.get("fix_versions", []) or [])
            findings.append(Finding(
                check_id="sca:pip", title="Zafiyetli bagimlilik: " + name,
                severity="High", confidence="Kesin",
                url=name + " " + ver, method="",
                evidence=vuln.get("id", "") + ": " + (vuln.get("description", "")[:80]),
                detail="Kullanilan Python paketinde bilinen zafiyet.",
                remediation="Guncelleyin" + (" -> " + fix if fix else ""),
                cwe="CWE-1104", references=[]))
    return findings


def _note(msg: str) -> Finding:
    return Finding(check_id="sca", title="SCA notu", severity="Info",
                   confidence="Kesin", url="(SCA)", method="", evidence=msg,
                   detail="", remediation="", cwe="", references=[])


def scan_deps(path: str) -> List[Finding]:
    """Verilen klasorde bagimlilik zafiyetlerini tarar."""
    findings: List[Finding] = []
    # Alt klasorlerde de package-lock arayabilmek icin ilk seviyeleri gez
    checked_npm = False
    for root, dirs, files in os.walk(path):
        # Cok derine inme
        depth = root[len(path):].count(os.sep)
        if depth > 2:
            dirs[:] = []
            continue
        dirs[:] = [d for d in dirs if d not in
                   ("node_modules", ".git", "venv", ".venv", "dist", "build")]
        if "package-lock.json" in files or "package.json" in files:
            findings.extend(_npm_audit(root))
            checked_npm = True
        if "requirements.txt" in files:
            findings.extend(_pip_audit(root, "requirements.txt"))
    if not checked_npm and not findings:
        findings.append(_note("Kilit dosyasi bulunamadi (package-lock.json / "
                              "requirements.txt)."))
    # Ciddiyet sirasi
    findings.sort(key=lambda f: f.sort_key())
    return findings

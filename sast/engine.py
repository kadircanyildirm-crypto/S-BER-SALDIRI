"""
sast/engine.py - Kaynak agacini gezip SAST kurallarini uygular.

Cikti, scanner.models.Finding listesidir (DAST ile ayni rapor altyapisi
kullanilabilsin diye). Finding.url alanina 'dosya:satir' yazilir.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import List

from scanner.models import Finding
from .rules import RULES, Rule

# Gezilmeyecek klasorler (bagimlilik/derleme ciktilari vs.)
SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "venv", ".venv", "env", ".env.d",
    "__pycache__", ".idea", ".vscode", "vendor", "dist", "build", "target",
    ".next", ".nuxt", "coverage", "out", ".pytest_cache", "site-packages",
    "bower_components", ".gradle", ".mvn",
}
# Metin kabul edilen uzantilar
TEXT_EXT = {
    "py", "js", "jsx", "ts", "tsx", "mjs", "cjs", "php", "php5", "phtml",
    "java", "rb", "go", "cs", "html", "htm", "jinja", "jinja2", "j2", "twig",
    "erb", "ejs", "hbs", "yaml", "yml", "json", "ini", "cfg", "conf", "env",
    "properties", "xml", "sh", "bash", "tf", "sql",
}
MAX_FILE_BYTES = 1_500_000
MAX_HITS_PER_RULE_PER_FILE = 15


@dataclass
class SastResult:
    root: str
    findings: List[Finding] = field(default_factory=list)
    files_scanned: int = 0
    files_skipped: int = 0


def _ext(name: str) -> str:
    return name.rsplit(".", 1)[-1].lower() if "." in name else ""


def _rule_applies(rule: Rule, ext: str) -> bool:
    return "*" in rule.langs or ext in rule.langs


def _read_text(path: str):
    try:
        if os.path.getsize(path) > MAX_FILE_BYTES:
            return None
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            content = fh.read()
        if "\x00" in content[:4096]:  # ikili dosya
            return None
        return content
    except OSError:
        return None


def scan_path(root: str, progress=None) -> SastResult:
    say = progress or (lambda _m: None)
    result = SastResult(root=root)
    compiled = [(r, r.compiled()) for r in RULES]

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS
                       and not d.startswith(".")]
        for fname in filenames:
            ext = _ext(fname)
            if ext not in TEXT_EXT:
                result.files_skipped += 1
                continue
            full = os.path.join(dirpath, fname)
            content = _read_text(full)
            if content is None:
                result.files_skipped += 1
                continue
            result.files_scanned += 1
            rel = os.path.relpath(full, root).replace("\\", "/")
            lines = content.split("\n")
            applicable = [(r, rx) for (r, rx) in compiled if _rule_applies(r, ext)]
            for rule, rx in applicable:
                seen_lines = set()
                # Tum dosyayi tara -> cok-satirli desenler de yakalanir.
                for m in rx.finditer(content):
                    line_no = content.count("\n", 0, m.start()) + 1
                    if line_no in seen_lines:
                        continue
                    seen_lines.add(line_no)
                    if len(seen_lines) > MAX_HITS_PER_RULE_PER_FILE:
                        break
                    snippet = (lines[line_no - 1].strip()
                               if line_no - 1 < len(lines) else m.group(0).strip())
                    if len(snippet) > 160:
                        snippet = snippet[:160] + "..."
                    result.findings.append(Finding(
                        check_id="sast:" + rule.id, title=rule.title,
                        severity=rule.severity, confidence=rule.confidence,
                        url=rel + ":" + str(line_no), method="", param=None,
                        evidence="Satir " + str(line_no) + ": " + snippet,
                        detail="Statik desen eslesti (elle dogrulanmali).",
                        remediation=rule.remediation, cwe=rule.cwe,
                        references=[], repro=rel + ":" + str(line_no)))
        if result.files_scanned and result.files_scanned % 200 == 0:
            say("{n} dosya tarandi...".format(n=result.files_scanned))

    # Ciddiyet + dosya sirasi
    result.findings.sort(key=lambda f: f.sort_key())
    return result

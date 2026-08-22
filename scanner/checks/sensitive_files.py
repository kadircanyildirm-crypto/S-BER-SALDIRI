"""
scanner/checks/sensitive_files.py - Acikta kalmis hassas dosya/dizin tespiti.

Yaygin hassas yollara (ornek: /.git/config, /.env, yedekler, /server-status)
salt-okunur GET istekleri atar ve icerik imzasiyla dogrular. Yalnizca kapsam
icindeki koke istek gonderir; dosya olusturmaz/degistirmez.
"""
from __future__ import annotations

import re
from typing import List, Tuple
from urllib.parse import urljoin, urlparse, urlunparse

from ..models import Finding
from .base import Check, ScanContext

# (yol, cevapta aranan imza regex'i veya None=sadece 200 yeter, ciddiyet)
PROBES: List[Tuple[str, str, str]] = [
    ("/.git/config", r"\[core\]|repositoryformatversion", "High"),
    ("/.git/HEAD", r"ref:\s*refs/", "High"),
    ("/.env", r"(APP_KEY|DB_PASSWORD|SECRET|API_KEY)\s*=", "Critical"),
    ("/.svn/entries", r"^\d+|svn", "Medium"),
    ("/.DS_Store", r"Bud1|\x00\x00\x00", "Low"),
    ("/.htaccess", r"RewriteEngine|Order allow", "Medium"),
    ("/config.php.bak", r"<\?php|\$db|password", "High"),
    ("/wp-config.php.bak", r"DB_PASSWORD|DB_NAME", "Critical"),
    ("/backup.zip", None, "Medium"),
    ("/backup.sql", r"CREATE TABLE|INSERT INTO", "High"),
    ("/database.sql", r"CREATE TABLE|INSERT INTO", "High"),
    ("/server-status", r"Apache Server Status|Server Version", "Medium"),
    ("/phpinfo.php", r"phpinfo\(\)|PHP Version", "Medium"),
    ("/.well-known/security.txt", r"Contact:", "Info"),
    ("/robots.txt", r"User-agent", "Info"),
]


class SensitiveFilesCheck(Check):
    id = "exposure"
    name = "Hassas Dosya Ifsasi"

    def run(self, ctx: ScanContext) -> List[Finding]:
        p = urlparse(ctx.target)
        root = urlunparse((p.scheme, p.netloc, "", "", "", ""))
        findings: List[Finding] = []
        for path, sig, sev in PROBES:
            url = urljoin(root + "/", path.lstrip("/"))
            try:
                r = ctx.client.get(url, allow_redirects=False)
            except Exception:  # noqa: BLE001
                continue
            if r.status != 200:
                continue
            body = r.text
            if sig is not None and not re.search(sig, body, re.IGNORECASE):
                continue
            # 200 + (imza yoksa) icerik bos degilse anlamli kabul et.
            if sig is None and len(body) == 0:
                continue
            info_only = sev == "Info"
            findings.append(Finding(
                check_id=self.id,
                title=("Erisilebilir dosya: " if info_only else "Hassas dosya ifsasi: ") + path,
                severity=sev, confidence="Kesin", url=url,
                evidence="HTTP 200; " + ("imza eslesti." if sig else "icerik mevcut."),
                detail="Bu yol disaridan erisilebilir ve hassas bilgi (kaynak kod, "
                       "kimlik bilgisi, yedek) sizdirabilir." if not info_only
                       else "Bu bilgi dosyasi erisilebilir; kesif icin faydalidir.",
                remediation="Dosyayi web kokunden kaldirin veya erisimi engelleyin; "
                            "yedekleri ve VCS klasorlerini yayina almayin.",
                cwe="CWE-538", references=[],
            ))
        return findings

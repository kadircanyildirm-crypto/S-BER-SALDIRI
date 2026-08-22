"""
scanner/checks/jwt_analysis.py - JWT zafiyet analizi.

Oturum cerezlerinde ve cevap govdelerinde JWT arar; cozup su zayifliklari bulur:
  - alg=none            -> imza atlatma (Critical)
  - zayif HMAC secret   -> kucuk sozlukle imza kirilirsa token forge edilir (Critical)
  - exp claim yok       -> suresiz token (Medium)
  - cok uzun gecerlilik  -> (Low)
  - payload'da hassas alan (password/ssn) (Medium)
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import time
from typing import List, Optional

from ..models import Finding
from .base import Check, ScanContext

_JWT_RE = re.compile(r"eyJ[A-Za-z0-9_\-]{6,}\.eyJ[A-Za-z0-9_\-]{6,}\.[A-Za-z0-9_\-]*")
WEAK_SECRETS = ["secret", "password", "123456", "changeme", "jwt_secret",
                "your-256-bit-secret", "supersecret", "admin", "key", "test",
                "s3cr3t", "jwtsecret", "mysecret", "token", "secretkey"]


def _b64url(seg: str) -> Optional[bytes]:
    try:
        pad = "=" * (-len(seg) % 4)
        return base64.urlsafe_b64decode(seg + pad)
    except Exception:  # noqa: BLE001
        return None


def _decode(token: str):
    parts = token.split(".")
    if len(parts) != 3:
        return None
    h = _b64url(parts[0])
    p = _b64url(parts[1])
    if not h or not p:
        return None
    try:
        header = json.loads(h)
        payload = json.loads(p)
    except Exception:  # noqa: BLE001
        return None
    return header, payload, parts


class JwtAnalysisCheck(Check):
    id = "jwt"
    name = "JWT Zafiyet Analizi"

    def run(self, ctx: ScanContext) -> List[Finding]:
        tokens = set()
        # 1) Oturum cerezleri (deger dahil)
        try:
            for c in ctx.client.session.cookies:
                if c.value and _JWT_RE.fullmatch(c.value or ""):
                    tokens.add(c.value)
        except Exception:  # noqa: BLE001
            pass
        # 2) Cevap govdeleri + Set-Cookie
        for page in ctx.pages:
            for m in _JWT_RE.finditer(page.body):
                tokens.add(m.group(0))
            sc = page.headers.get("Set-Cookie", "") or page.headers.get("set-cookie", "")
            for m in _JWT_RE.finditer(sc):
                tokens.add(m.group(0))

        findings: List[Finding] = []
        for tok in list(tokens)[:10]:
            findings.extend(self._analyze(ctx, tok))
        return findings

    def _finding(self, sev, conf, title, evidence, remediation, cwe="CWE-347"):
        return Finding(check_id=self.id, title=title, severity=sev, confidence=conf,
                       url="(JWT)", method="", evidence=evidence,
                       detail="JSON Web Token zafiyeti.", remediation=remediation,
                       cwe=cwe, references=[
                           "https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_for_Java_Cheat_Sheet.html"])

    def _analyze(self, ctx, token) -> List[Finding]:
        dec = _decode(token)
        if not dec:
            return []
        header, payload, parts = dec
        out: List[Finding] = []
        alg = str(header.get("alg", "")).lower()

        if alg == "none":
            out.append(self._finding(
                "Critical", "Kesin", "JWT alg=none (imza atlatma)",
                "Token basligi alg=none; imza dogrulanmiyorsa saldirgan istedigi "
                "payload'i uretebilir.", "alg allow-list zorunlu kilin (ornek HS256/"
                "RS256); 'none' asla kabul etmeyin."))

        # Zayif HMAC secret kirma
        if alg in ("hs256", "hs384", "hs512"):
            signing_input = (parts[0] + "." + parts[1]).encode()
            sig = _b64url(parts[2]) or b""
            hfun = {"hs256": hashlib.sha256, "hs384": hashlib.sha384,
                    "hs512": hashlib.sha512}[alg]
            for secret in WEAK_SECRETS:
                calc = hmac.new(secret.encode(), signing_input, hfun).digest()
                if hmac.compare_digest(calc, sig):
                    out.append(self._finding(
                        "Critical", "Kesin", "JWT zayif HMAC secret: '" + secret + "'",
                        "Token imzasi zayif bir sozluk sirriyla ('" + secret + "') "
                        "dogrulandi; saldirgan gecerli token forge edebilir.",
                        "Guclu, rastgele (>=32 bayt) bir secret kullanin ve ortam "
                        "degiskeninden okuyun.", "CWE-326"))
                    break

        # exp claim
        if "exp" not in payload:
            out.append(self._finding(
                "Medium", "Kesin", "JWT 'exp' (son kullanma) claim'i yok",
                "Token'da exp yok -> suresiz gecerli olabilir (calinirsa kalici erisim).",
                "Kisa omurlu exp ekleyin ve yenileme (refresh) mekanizmasi kullanin.",
                "CWE-613"))
        else:
            try:
                iat = int(payload.get("iat", 0))
                exp = int(payload["exp"])
                if iat and (exp - iat) > 30 * 24 * 3600:
                    out.append(self._finding(
                        "Low", "Kesin", "JWT cok uzun gecerlilik suresi",
                        "Token gecerliligi 30 gunden uzun.",
                        "Erisim token'lari kisa omurlu olmali (dakika/saat).", "CWE-613"))
            except (ValueError, TypeError):
                pass

        # Hassas veri
        low = json.dumps(payload).lower()
        if re.search(r"password|passwd|ssn|credit|secret", low):
            out.append(self._finding(
                "Medium", "Olasi", "JWT payload'inda hassas veri",
                "Payload hassas alan iceriyor olabilir (JWT payload sifrelenmez, "
                "sadece imzalanir).", "Hassas veriyi token payload'ina koymayin.",
                "CWE-312"))
        return out

"""
scanner/auth.py - Kimlik dogrulamali tarama destegi.

Iki yol:
  1) Hazir cerez : --cookie "session=...; token=..."  -> oturuma yazilir.
  2) Form login  : --login-url + --login-data          -> POST edilir, cerezler alinir.

Oturumun gercekten acildigini dogrulamak icin bir kontrol sayfasi ve
"giris yapildi" belirteci (indicator) kullanilir. Bu sayede korumali
sayfalar da taranabilir.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, Optional
from urllib.parse import parse_qsl

from .http_client import Client


@dataclass
class AuthConfig:
    cookie: Optional[str] = None          # "k=v; k2=v2"
    login_url: Optional[str] = None
    login_data: Optional[str] = None      # "user=a&pass=b" (form-encoded)
    check_url: Optional[str] = None
    indicator: Optional[str] = None       # giris yapilinca gorunen metin

    def enabled(self) -> bool:
        return bool(self.cookie or self.login_url)


def _parse_cookie(cookie: str) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for part in cookie.split(";"):
        part = part.strip()
        if "=" in part:
            k, v = part.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def apply_auth(client: Client, cfg: AuthConfig) -> str:
    """
    Kimlik dogrulamayi uygular. Durum mesajini dondurur (rapor/gunluk icin).
    Oturum dogrulanamazsa RuntimeError firlatir.
    """
    if cfg.cookie:
        for k, v in _parse_cookie(cfg.cookie).items():
            client.session.cookies.set(k, v)

    if cfg.login_url:
        data = dict(parse_qsl(cfg.login_data or "", keep_blank_values=True))
        # Client, kapsam disi login_url'i zaten reddeder.
        resp = client.post(cfg.login_url, data=data, allow_redirects=True)
        if resp.status >= 400:
            raise RuntimeError(
                "Login istegi HTTP {s} dondu; kimlik bilgilerini/URL'yi kontrol edin."
                .format(s=resp.status))

    # Dogrulama
    if cfg.check_url:
        r = client.get(cfg.check_url, allow_redirects=True)
        if cfg.indicator:
            if cfg.indicator in r.text:
                return "Oturum dogrulandi (belirtec bulundu)."
            raise RuntimeError(
                "Oturum dogrulanamadi: '{ind}' belirteci kontrol sayfasinda yok. "
                "Login basarisiz olabilir.".format(ind=cfg.indicator))
        return "Kontrol sayfasi HTTP {s} (belirtec verilmedi).".format(s=r.status)

    return "Kimlik bilgileri uygulandi (dogrulama sayfasi verilmedi)."

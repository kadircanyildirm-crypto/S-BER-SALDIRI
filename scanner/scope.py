"""
scanner/scope.py - YETKI ve KAPSAM (SCOPE) KILIDI  [ETIK OMURGA]
================================================================
Bu tarayici GERCEK hedeflere gercek testler uygular. Bu gucun tek etik
siniri YETKIDIR: yalnizca SAHIBI oldugun ya da YAZILI IZNIN oldugun
sistemleri test edebilirsin.

Kilit iki katmanlidir:
  1) Kapsam (scope): hedef host, izin verilen listede olmali. Aksi halde
     hicbir istek gonderilmez (OutOfScopeError).
  2) Yetki onayi: tarama baslamadan once acik onay gerekir
     (etkilesimli 'yes' ya da --i-am-authorized bayragi).

Kapsam eslestirme: tam host esitligi veya "*.example.com" gibi joker
alt-alan kaliplari. IP'ler tam esitlikle karsilastirilir.
"""
from __future__ import annotations

import fnmatch
import os
from urllib.parse import urlparse
from typing import Iterable, List


class OutOfScopeError(RuntimeError):
    """Kapsam disi bir hedefe istek atilmaya calisildiginda firlatilir."""


class AuthorizationError(RuntimeError):
    """Yetki onayi verilmeden tarama baslatilmaya calisildiginda firlatilir."""


class Scope:
    def __init__(self, patterns: Iterable[str]) -> None:
        # Kaliplari normalize et: bosluklari temizle, kucuk harfe cevir.
        self.patterns: List[str] = []
        for p in patterns:
            p = (p or "").strip().lower()
            if not p or p.startswith("#"):
                continue
            # Kullanici URL yapistirdiysa yalnizca host'u al.
            if "://" in p:
                p = urlparse(p).hostname or p
            self.patterns.append(p)

    @classmethod
    def from_file(cls, path: str) -> "Scope":
        if not os.path.exists(path):
            raise FileNotFoundError(
                "Kapsam dosyasi bulunamadi: " + path +
                "  (scope.txt.example dosyasini kopyalayip doldurun)"
            )
        with open(path, "r", encoding="utf-8") as fh:
            return cls(fh.readlines())

    def is_empty(self) -> bool:
        return not self.patterns

    def contains_host(self, host: str) -> bool:
        host = (host or "").strip().lower()
        if not host:
            return False
        for pat in self.patterns:
            if host == pat:
                return True
            # *.example.com -> alt alanlar; example.com'un kendisi de dahil.
            if pat.startswith("*."):
                base = pat[2:]
                if host == base or host.endswith("." + base):
                    return True
            if fnmatch.fnmatch(host, pat):
                return True
        return False

    def assert_url(self, url: str) -> str:
        host = urlparse(url).hostname or ""
        if not self.contains_host(host):
            raise OutOfScopeError(
                "KAPSAM DISI: '" + host + "' izin listenizde yok. Bu tarayici "
                "yalnizca kapsam (scope) dosyasinda tanimlanmis, test etme "
                "yetkiniz olan hedeflere istek gonderir. Yetkiniz olmayan bir "
                "sistemi taramak yasa disidir."
            )
        return url

    def describe(self) -> str:
        return ", ".join(self.patterns) if self.patterns else "(bos)"


def confirm_authorization(scope: Scope, target: str, assume_yes: bool) -> None:
    """
    Tarama baslamadan once acik yetki onayi ister.
    assume_yes=True ise (--i-am-authorized) etkilesimsiz calismaya izin verir,
    ancak onay yine de gunlukte kayit altina alinir.
    """
    banner = (
        "\n" + "!" * 66 + "\n"
        "  YETKI ONAYI GEREKLI\n"
        "  Hedef      : " + target + "\n"
        "  Kapsam     : " + scope.describe() + "\n"
        "  Yalnizca SAHIBI oldugunuz ya da YAZILI IZNINIZ olan sistemleri\n"
        "  test edebilirsiniz. Yetkisiz tarama yasa disidir ve etik degildir.\n"
        + "!" * 66
    )
    print(banner)
    if assume_yes:
        print("  [--i-am-authorized] ile yetki beyan edildi. Devam ediliyor.")
        return
    try:
        answer = input("  Bu hedefi test etme yetkiniz oldugunu onayliyor musunuz? "
                       "(yes/no): ").strip().lower()
    except EOFError:
        answer = "no"
    if answer not in ("yes", "y", "evet", "e"):
        raise AuthorizationError("Yetki onaylanmadi. Tarama iptal edildi.")

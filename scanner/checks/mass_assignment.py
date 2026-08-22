"""
scanner/checks/mass_assignment.py - Mass-assignment ve Prototype Pollution.

- MassAssignmentCheck: JSON govdeli isteklere ayricalikli alanlar (role/isAdmin/
  isPremium/balance...) ekleyip, cevabin bunlari KABUL edip yansittigina bakar
  (yetki/uyelik yukseltme).
- PrototypePollutionCheck: JSON govdeye __proto__ ile bir isaretci enjekte edip
  cevaba yansiyip yansimadigina/hata olusup olusmadigina bakar.

Ikisi de yalnizca JSON govdeli (API) enjeksiyon noktalarinda calisir.
"""
from __future__ import annotations

import json
from typing import Dict, List, Set

from ..models import Finding, InjectionPoint
from .base import Check, ScanContext
from .util import unique_marker

PRIV_FIELDS = {
    "role": "admin", "isAdmin": True, "is_admin": True, "admin": True,
    "isPremium": True, "premium": True, "membershipTier": "premium",
    "tier": "premium", "verified": True, "isVerified": True,
    "emailVerified": True, "balance": 999999, "credits": 999999,
}


class MassAssignmentCheck(Check):
    id = "massassign"
    name = "Mass Assignment"

    def run(self, ctx: ScanContext) -> List[Finding]:
        # Her JSON POST/PUT/PATCH formu icin tek deneme (form bazinda grupla)
        forms: Dict[str, InjectionPoint] = {}
        for ip in ctx.injection_points:
            if ip.where == "body" and getattr(ip, "body_kind", "form") == "json" \
                    and ip.method in ("POST", "PUT", "PATCH"):
                forms.setdefault(ip.method + " " + ip.url, ip)
        findings: List[Finding] = []
        seen: Set[str] = set()
        for ip in forms.values():
            f = self._test(ctx, ip)
            if f and ip.url not in seen:
                seen.add(ip.url)
                findings.append(f)
        return findings

    def _test(self, ctx: ScanContext, ip: InjectionPoint):
        body = dict(ip.params)
        marker_fields = {}
        for k, v in PRIV_FIELDS.items():
            if k not in body:
                body[k] = v
                marker_fields[k] = v
        if not marker_fields:
            return None
        try:
            r = ctx.client.request_json(ip.method, ip.url, body)
        except Exception:  # noqa: BLE001
            return None
        # Cevap, enjekte edilen ayricalikli alani yansitiyor mu?
        text = r.text
        reflected = [k for k in marker_fields
                     if ('"' + k + '"') in text and str(marker_fields[k]).lower()
                     in text.lower()]
        if reflected and r.status < 400:
            return Finding(
                check_id=self.id, title="Mass assignment (ayricalikli alan kabul edildi)",
                severity="High", confidence="Olasi", url=ip.url, method=ip.method,
                param=", ".join(reflected),
                evidence="Enjekte edilen ayricalikli alan(lar) " + str(reflected)
                         + " cevaba yansidi (HTTP " + str(r.status) + ").",
                detail="Istek govdesine eklenen role/isAdmin gibi alanlar kabul "
                       "ediliyorsa yetki/uyelik yukseltme mumkun olabilir.",
                remediation="Guncellenebilir alanlari allow-list ile sinirlayin "
                            "(sadece izin verilen alanlari modele yazin).",
                cwe="CWE-915", references=[
                    "https://cheatsheetseries.owasp.org/cheatsheets/Mass_Assignment_Cheat_Sheet.html"])
        return None


class PrototypePollutionCheck(Check):
    id = "protopollution"
    name = "Prototype Pollution"

    def run(self, ctx: ScanContext) -> List[Finding]:
        forms: Dict[str, InjectionPoint] = {}
        for ip in ctx.injection_points:
            if ip.where == "body" and getattr(ip, "body_kind", "form") == "json" \
                    and ip.method in ("POST", "PUT", "PATCH"):
                forms.setdefault(ip.method + " " + ip.url, ip)
        findings: List[Finding] = []
        for ip in forms.values():
            f = self._test(ctx, ip)
            if f:
                findings.append(f)
        return findings

    def _test(self, ctx: ScanContext, ip: InjectionPoint):
        marker = unique_marker("pp")
        # __proto__ ile isaretci enjekte et (JSON string olarak gonder)
        polluted = dict(ip.params)
        payload = {**polluted, "__proto__": {marker: "polluted"},
                   "constructor": {"prototype": {marker: "polluted"}}}
        try:
            # request_json body'yi olduğu gibi gonderir
            r = ctx.client.request_json(ip.method, ip.url, payload)
        except Exception:  # noqa: BLE001
            return None
        # Isaretci geri yansidi mi (gadget) veya beklenmedik 500?
        if marker in r.text:
            return Finding(
                check_id=self.id, title="Prototype Pollution (olasi)",
                severity="Medium", confidence="Olasi", url=ip.url, method=ip.method,
                param="__proto__",
                evidence="__proto__ ile enjekte edilen isaretci '" + marker +
                         "' cevaba yansidi.",
                detail="__proto__/constructor uzerinden Object prototypeu "
                       "kirletilebiliyor olabilir; DoS/RCE/yetki atlatmaya gidebilir.",
                remediation="Girdi anahtarlarindan __proto__/constructor/prototype'i "
                            "reddedin; Object.create(null) / Map kullanin; guvenli "
                            "merge kutuphaneleri tercih edin.",
                cwe="CWE-1321", references=[
                    "https://owasp.org/www-community/attacks/Prototype_pollution"])
        return None

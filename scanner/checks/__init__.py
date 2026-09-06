"""
scanner/checks paketi - Tum kontrolleri tek bir kayit altinda toplar.
"""
from __future__ import annotations

from typing import Dict, List

from .base import Check, ScanContext
from .recon import DnsReconCheck, PortScanCheck, TechFingerprintCheck
from .access_control import ForcedBrowsingCheck, IdorCheck
from .idor_auto import IdorAutoCheck
from .client_secrets import ClientSecretsCheck
from .jwt_analysis import JwtAnalysisCheck
from .mass_assignment import MassAssignmentCheck, PrototypePollutionCheck
from .sql_injection import SqlInjectionCheck
from .xss import XssCheck
from .stored_xss import StoredXssCheck
from .command_injection import CommandInjectionCheck
from .injection_advanced import (
    LdapInjectionCheck,
    NoSqlInjectionCheck,
    SstiCheck,
    XPathInjectionCheck,
)
from .path_traversal import PathTraversalCheck
from .open_redirect import OpenRedirectCheck
from .ssrf import SsrfCheck
from .xxe import XxeCheck
from .header_attacks import (
    ClickjackingCheck,
    CrlfInjectionCheck,
    HostHeaderInjectionCheck,
)
from .cors import CorsCheck
from .http_methods import HttpMethodsCheck
from .discovery import (
    DefaultCredentialsCheck,
    DirectoryListingCheck,
    GraphQLIntrospectionCheck,
)
from .sensitive_files import SensitiveFilesCheck
from .tls import TlsCheck
from .passive import (
    CookieFlagsCheck,
    CsrfCheck,
    InfoDisclosureCheck,
    SecurityHeadersCheck,
)
# --- Genisletilmis kontroller (yetkili test + savunma/dayaniklilik) ---
from .graphql_injection import GraphQLInjectionCheck
from .takeover import SubdomainTakeoverCheck
from .websocket import WebSocketCheck
from .race_condition import RaceConditionCheck
from .cve_assess import CveAssessCheck
from .resilience import DefensePostureCheck, DosResilienceCheck
from .email_auth import EmailAuthCheck


def all_checks() -> List[Check]:
    """Varsayilan calistirma sirasi."""
    return [
        # --- Kesif (recon) ---
        PortScanCheck(),
        DnsReconCheck(),
        TechFingerprintCheck(),
        # --- Enjeksiyon ailesi ---
        SqlInjectionCheck(),
        CommandInjectionCheck(),
        SstiCheck(),
        NoSqlInjectionCheck(),
        LdapInjectionCheck(),
        XPathInjectionCheck(),
        # --- XSS ---
        XssCheck(),
        StoredXssCheck(),
        # --- Dosya / erisim ---
        PathTraversalCheck(),
        OpenRedirectCheck(),
        ForcedBrowsingCheck(),
        IdorCheck(),
        IdorAutoCheck(),
        MassAssignmentCheck(),
        PrototypePollutionCheck(),
        JwtAnalysisCheck(),
        ClientSecretsCheck(),
        # --- Sunucu tarafli ---
        SsrfCheck(),
        XxeCheck(),
        # --- Baslik tabanli ---
        CrlfInjectionCheck(),
        HostHeaderInjectionCheck(),
        ClickjackingCheck(),
        CorsCheck(),
        HttpMethodsCheck(),
        # --- Kesif / yapilandirma ---
        DirectoryListingCheck(),
        GraphQLIntrospectionCheck(),
        DefaultCredentialsCheck(),
        SensitiveFilesCheck(),
        SecurityHeadersCheck(),
        CookieFlagsCheck(),
        CsrfCheck(),
        InfoDisclosureCheck(),
        TlsCheck(),
        # --- Genisletilmis: yetkili-test degerlendirmeleri ---
        GraphQLInjectionCheck(),
        SubdomainTakeoverCheck(),
        WebSocketCheck(),
        RaceConditionCheck(),
        CveAssessCheck(),
        # --- Genisletilmis: savunma / dayaniklilik ("saldiri olsa ne kadar dayanir") ---
        DosResilienceCheck(),
        DefensePostureCheck(),
        EmailAuthCheck(),
    ]


def checks_by_id() -> Dict[str, Check]:
    return {c.id: c for c in all_checks()}


__all__ = ["Check", "ScanContext", "all_checks", "checks_by_id"]

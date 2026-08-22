"""
scanner/checks/recon.py - Kesif (reconnaissance) kontrolleri.

Listedeki en temel seviyeyi kapsar: host/port kesfi, banner grabbing,
DNS/WHOIS bilgi toplama, teknoloji parmak izi, acik servis kesfi.
Yalnizca KAPSAM icindeki hedef host'a uygulanir (scope zorunlu).
Salt-okunur/pasiftir; hedefe zarar vermez.
"""
from __future__ import annotations

import socket
import ssl
from typing import List
from urllib.parse import urlparse

from ..models import Finding, Page
from .base import Check, ScanContext

# Port -> servis adi (yaygin portlar)
COMMON_PORTS = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http",
    110: "pop3", 111: "rpcbind", 135: "msrpc", 139: "netbios-ssn", 143: "imap",
    443: "https", 445: "smb", 465: "smtps", 587: "submission", 993: "imaps",
    995: "pop3s", 1433: "mssql", 1521: "oracle", 2049: "nfs", 3000: "node-dev",
    3306: "mysql", 3389: "rdp", 5000: "http-alt", 5432: "postgresql", 5900: "vnc",
    5985: "winrm", 6379: "redis", 8000: "http-alt", 8080: "http-proxy",
    8443: "https-alt", 8888: "http-alt", 9200: "elasticsearch", 11211: "memcached",
    27017: "mongodb",
}
# Kimlik dogrulamasiz/internete acilmamasi gereken hassas servisler
RISKY_SERVICES = {
    "redis", "mongodb", "memcached", "elasticsearch", "mysql", "postgresql",
    "mssql", "oracle", "vnc", "rdp", "smb", "telnet", "nfs",
}


class PortScanCheck(Check):
    id = "portscan"
    name = "Port Tarama + Banner"

    def _grab_banner(self, host: str, port: int) -> str:
        try:
            with socket.create_connection((host, port), timeout=1.0) as s:
                s.settimeout(1.0)
                # Bazi servisler baglaninca banner gonderir; HTTP'ye kucuk bir durte.
                if port in (80, 8080, 8000, 8888, 3000, 5000):
                    s.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
                data = s.recv(120)
                return data.decode("latin-1", "replace").strip().replace("\r\n", " | ")
        except OSError:
            return ""

    def run(self, ctx: ScanContext) -> List[Finding]:
        host = urlparse(ctx.target).hostname or ""
        if not ctx.client.scope.contains_host(host):
            return []
        open_ports = []
        banners = {}
        for port, svc in COMMON_PORTS.items():
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(0.5)
            try:
                if s.connect_ex((host, port)) == 0:
                    open_ports.append((port, svc))
            except OSError:
                pass
            finally:
                s.close()

        findings: List[Finding] = []
        if open_ports:
            for port, svc in open_ports:
                b = self._grab_banner(host, port)
                if b:
                    banners[port] = b
            summary = ", ".join("{p}/{s}".format(p=p, s=s) for p, s in open_ports)
            findings.append(Finding(
                check_id=self.id, title="Acik portlar / servisler",
                severity="Info", confidence="Kesin", url=host, method="TCP",
                evidence="Acik: " + summary + (
                    ("  |  Banner: " + "; ".join(
                        "{p}={b}".format(p=p, b=banners[p][:60]) for p in banners))
                    if banners else ""),
                detail="Acik portlar saldiri yuzeyini olusturur; her servis ayri bir "
                       "giris noktasidir.",
                remediation="Gereksiz servisleri kapatin, guvenlik duvari ile portlari "
                            "sinirlayin, banner'lardan surum bilgisini gizleyin.",
                cwe="CWE-200", references=[]))
            # Hassas servis internete/erisime acik mi?
            for port, svc in open_ports:
                if svc in RISKY_SERVICES:
                    findings.append(Finding(
                        check_id=self.id,
                        title="Hassas servis acik: " + svc + " (" + str(port) + ")",
                        severity="Medium", confidence="Kesin", url=host, method="TCP",
                        evidence="{s} servisi {p} portunda erisilebilir.".format(
                            s=svc, p=port),
                        detail="Veritabani/uzak-erisim servisleri dogrudan erisime "
                               "acik olmamali; sik sik kimlik dogrulamasiz veya zayif "
                               "yapilandirilmis olurlar.",
                        remediation="Servisi yalnizca ic aga/localhost'a baglayin, "
                                    "guvenlik duvari ile kisitlayin, kimlik dogrulama "
                                    "ve sifreleme uygulayin.",
                        cwe="CWE-668", references=[]))
        return findings


class DnsReconCheck(Check):
    id = "dnsrecon"
    name = "DNS Bilgi Toplama"

    def run(self, ctx: ScanContext) -> List[Finding]:
        host = urlparse(ctx.target).hostname or ""
        # IP verildiyse DNS enum anlamsiz.
        try:
            socket.inet_aton(host)
            is_ip = True
        except OSError:
            is_ip = False
        if is_ip or not host:
            return []

        records = {}
        # A/AAAA (stdlib)
        try:
            infos = socket.getaddrinfo(host, None)
            ips = sorted({i[4][0] for i in infos})
            if ips:
                records["A/AAAA"] = ", ".join(ips)
        except OSError:
            pass
        # MX/NS/TXT/CNAME/SOA (dnspython varsa)
        try:
            import dns.resolver  # type: ignore
            for rr in ("MX", "NS", "TXT", "CNAME", "SOA"):
                try:
                    ans = dns.resolver.resolve(host, rr, lifetime=5)
                    records[rr] = ", ".join(str(r.to_text())[:80] for r in ans)[:300]
                except Exception:  # noqa: BLE001
                    pass
        except ImportError:
            records["not"] = "dnspython yok (MX/NS/TXT icin: pip install dnspython)"

        if not records:
            return []
        ev = " | ".join("{k}: {v}".format(k=k, v=v) for k, v in records.items()
                        if k != "not")
        note = records.get("not", "")
        return [Finding(
            check_id=self.id, title="DNS kayitlari", severity="Info",
            confidence="Kesin", url=host, method="DNS",
            evidence=(ev or "kayit yok") + (("  (" + note + ")") if note else ""),
            detail="DNS kayitlari, alt alan adlari ve altyapi hakkinda kesif bilgisi verir.",
            remediation="Gereksiz kayitlari/alt alan adlarini temizleyin; hassas TXT "
                        "kayitlarini gizleyin.",
            cwe="CWE-200", references=[])]


class TechFingerprintCheck(Check):
    id = "techstack"
    name = "Teknoloji Parmak Izi"

    def run(self, ctx: ScanContext) -> List[Finding]:
        if not ctx.pages:
            return []
        page: Page = ctx.pages[0]
        lower = {k.lower(): v for k, v in page.headers.items()}
        tech = set()
        # Basliklar
        if "server" in lower:
            tech.add("Server: " + lower["server"])
        if "x-powered-by" in lower:
            tech.add("X-Powered-By: " + lower["x-powered-by"])
        if "x-aspnet-version" in lower:
            tech.add("ASP.NET " + lower["x-aspnet-version"])
        if "werkzeug" in lower.get("server", "").lower():
            tech.add("Flask/Werkzeug (Python)")
        # Cerez adlari
        cookie_hdr = lower.get("set-cookie", "")
        cookie_names = " ".join(c.get("name", "") for c in page.cookies) + " " + cookie_hdr
        markers = {
            "PHPSESSID": "PHP", "JSESSIONID": "Java/Servlet",
            "ASP.NET_SessionId": "ASP.NET", "laravel_session": "Laravel (PHP)",
            "csrftoken": "Django (olasi)", "sessionid": "Django (olasi)",
            "connect.sid": "Express (Node.js)", "_rails": "Ruby on Rails",
        }
        for m, name in markers.items():
            if m.lower() in cookie_names.lower():
                tech.add(name)
        # Govde imzalari
        body = page.body.lower()
        for sig, name in [("wp-content", "WordPress"), ("drupal", "Drupal"),
                          ("joomla", "Joomla"), ("/_next/", "Next.js"),
                          ("ng-version", "Angular"), ("react", "React (olasi)")]:
            if sig in body:
                tech.add(name)
        if not tech:
            return []
        return [Finding(
            check_id=self.id, title="Tespit edilen teknolojiler", severity="Info",
            confidence="Olasi", url=page.url, method="GET",
            evidence=" | ".join(sorted(tech)),
            detail="Teknoloji/surum parmak izi, saldirgana hedefe ozel bilinen "
                   "aciklari secme imkani verir.",
            remediation="Surum ve teknoloji ifsa eden basliklari/imzalari gizleyin.",
            cwe="CWE-200", references=[])]

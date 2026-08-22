"""
scanner/ingest.py - SPA/API endpoint kesfi (Strix-yonu upgrade).

Klasik crawler JS ile cagrilan API uclarini goremez. Bu modul 4 kaynaktan
enjeksiyon noktasi uretir:
  1) from_js       : servis edilen JS bundle'larindan fetch/axios/XHR URL'leri
  2) from_endpoints: elle yazilmis endpoint listesi (METHOD /path?x=1 [json body])
  3) from_openapi  : OpenAPI 3 / Swagger 2 speclerinden yollar+parametreler
  4) from_har      : tarayici DevTools HAR kaydindan gercek API cagrilari

Uretilen InjectionPoint'ler mevcut tum aktif check'lere beslenir.
"""
from __future__ import annotations

import json
import re
from typing import Dict, List, Optional
from urllib.parse import parse_qsl, urljoin, urlparse, urlunparse

from .http_client import Client
from .models import InjectionPoint

ACTION_WORDS = re.compile(r"(login|register|logout|vote|rate|rating|create|add|"
                          r"update|edit|delete|remove|set|save|submit|upload|"
                          r"follow|like|comment|report|purchase|checkout)",
                          re.IGNORECASE)


# --------------------------------------------------------------------------
def _stringify(d: dict) -> Dict[str, str]:
    out = {}
    for k, v in d.items():
        if isinstance(v, (dict, list)):
            out[k] = ""
        elif isinstance(v, bool):
            out[k] = "true" if v else "false"
        elif v is None:
            out[k] = ""
        else:
            out[k] = str(v)
    return out


def _points_from_request(method: str, url: str, body: Optional[dict],
                         body_kind: str, source: str) -> List[InjectionPoint]:
    points: List[InjectionPoint] = []
    p = urlparse(url)
    q = dict(parse_qsl(p.query, keep_blank_values=True))
    base = urlunparse((p.scheme, p.netloc, p.path, "", "", ""))
    method = method.upper()
    # Query parametreleri
    for name in q:
        points.append(InjectionPoint(method=method, url=base, params=dict(q),
                                     param=name, where="query", source=source))
    # Body alanlari
    if isinstance(body, dict) and body:
        sval = _stringify(body)
        for name in sval:
            points.append(InjectionPoint(method=method, url=base, params=dict(sval),
                                         param=name, where="body", source=source,
                                         body_kind=body_kind))
    return points


def _dedupe(points: List[InjectionPoint]) -> List[InjectionPoint]:
    seen = set()
    out = []
    for ip in points:
        key = (ip.method, ip.url, ip.where, ip.param)
        if key in seen:
            continue
        seen.add(key)
        out.append(ip)
    return out


# --------------------------------------------------------------------------
# 1) JS bundle'larindan kesif
# --------------------------------------------------------------------------
_RE_AXIOS = re.compile(r"axios\s*\.\s*(get|post|put|delete|patch)\s*\(\s*[`'\"]([^`'\"]+)[`'\"]", re.I)
_RE_XHR = re.compile(r"\.open\s*\(\s*[`'\"](GET|POST|PUT|DELETE|PATCH)[`'\"]\s*,\s*[`'\"]([^`'\"]+)[`'\"]", re.I)
_RE_FETCH = re.compile(r"fetch\s*\(\s*[`'\"]([^`'\"]+)[`'\"]([^)]{0,160})", re.I)
_RE_APIPATH = re.compile(r"[`'\"](\/api\/[A-Za-z0-9_\-\/.:${}%]+)[`'\"]")
_RE_METHOD_OPT = re.compile(r"method\s*:\s*[`'\"](\w+)[`'\"]", re.I)


def _clean_template(u: str) -> str:
    # `${...}` ve :param yer tutucularini test degeriyle degistir
    u = re.sub(r"\$\{[^}]*\}", "1", u)
    u = re.sub(r"/:([A-Za-z_]\w*)", "/1", u)
    return u


def _same_origin_or_relative(u: str, target: str) -> Optional[str]:
    if u.startswith(("http://", "https://")):
        if (urlparse(u).hostname or "") != (urlparse(target).hostname or ""):
            return None
        return u
    if u.startswith("/"):
        return urljoin(target, u)
    return None  # goreli olmayan / sema-siz atla


def from_js(client: Client, pages, target: str,
            max_scripts: int = 40) -> List[InjectionPoint]:
    # Sayfalardaki <script src> + inline JS topla
    import re as _re
    script_urls = []
    inline = []
    for page in pages:
        inline.append(page.body)
        for m in _re.finditer(r'<script[^>]+src=["\']([^"\']+)["\']', page.body, _re.I):
            su = _same_origin_or_relative(m.group(1), page.url)
            if su:
                script_urls.append(su)
    script_urls = list(dict.fromkeys(script_urls))[:max_scripts]

    blobs = list(inline)
    for su in script_urls:
        try:
            r = client.get(su, allow_redirects=False)
            if "javascript" in r.headers.get("Content-Type", "").lower() or su.endswith(".js"):
                blobs.append(r.text)
        except Exception:  # noqa: BLE001
            continue

    found: List[tuple] = []  # (method, url)
    for blob in blobs:
        for m in _RE_AXIOS.finditer(blob):
            found.append((m.group(1).upper(), m.group(2)))
        for m in _RE_XHR.finditer(blob):
            found.append((m.group(1).upper(), m.group(2)))
        for m in _RE_FETCH.finditer(blob):
            url = m.group(1)
            mo = _RE_METHOD_OPT.search(m.group(2) or "")
            found.append(((mo.group(1).upper() if mo else "GET"), url))
        for m in _RE_APIPATH.finditer(blob):
            path = m.group(1)
            method = "POST" if ACTION_WORDS.search(path) else "GET"
            found.append((method, path))

    points: List[InjectionPoint] = []
    for method, raw in found:
        u = _same_origin_or_relative(_clean_template(raw), target)
        if not u:
            continue
        pts = _points_from_request(method, u, None, "json", "JS")
        if pts:
            points.extend(pts)
        else:
            # Parametresiz uc: yine de kesif icin GET sayfasi olarak kaydet
            points.append(InjectionPoint(method=method, url=u.split("?")[0],
                                         params={}, param="", where="query",
                                         source="JS"))
    return _dedupe([p for p in points if p.param or p.method != "GET" or "/api/" in p.url])


# --------------------------------------------------------------------------
# 2) Endpoint listesi dosyasi
#    Ornek satir:  POST /api/user/rating {"anime_id":"1","score":"5"}
# --------------------------------------------------------------------------
def from_endpoints(path: str, target: str) -> List[InjectionPoint]:
    points: List[InjectionPoint] = []
    with open(path, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            m = re.match(r"(?i)^(GET|POST|PUT|DELETE|PATCH)\s+(\S+)(?:\s+(\{.*\}))?$", line)
            if m:
                method, url, body_raw = m.group(1), m.group(2), m.group(3)
            else:
                method, url, body_raw = "GET", line, None
            u = _same_origin_or_relative(url, target) or (
                url if url.startswith("http") else urljoin(target, url))
            body = None
            if body_raw:
                try:
                    body = json.loads(body_raw)
                except ValueError:
                    body = None
            points.extend(_points_from_request(method, u, body, "json", "endpoints"))
    return _dedupe(points)


# --------------------------------------------------------------------------
# 3) OpenAPI 3 / Swagger 2
# --------------------------------------------------------------------------
def _sample(schema: dict):
    t = (schema or {}).get("type", "string")
    if t in ("integer", "number"):
        return 1
    if t == "boolean":
        return True
    if t == "array":
        return []
    return "test"


def from_openapi(path: str, target: str) -> List[InjectionPoint]:
    with open(path, "r", encoding="utf-8") as fh:
        spec = json.load(fh)
    # Taban URL
    base = target
    servers = spec.get("servers")
    if servers and isinstance(servers, list) and servers[0].get("url"):
        su = servers[0]["url"]
        base = su if su.startswith("http") else urljoin(target, su)
    elif spec.get("basePath"):
        base = urljoin(target, spec["basePath"])

    points: List[InjectionPoint] = []
    for raw_path, item in (spec.get("paths") or {}).items():
        if not isinstance(item, dict):
            continue
        concrete = re.sub(r"\{[^}]+\}", "1", raw_path)
        url = urljoin(base.rstrip("/") + "/", concrete.lstrip("/"))
        for method, op in item.items():
            if method.lower() not in ("get", "post", "put", "delete", "patch"):
                continue
            if not isinstance(op, dict):
                continue
            query = {}
            for prm in op.get("parameters", []) or []:
                if prm.get("in") == "query":
                    query[prm.get("name", "p")] = str(
                        _sample(prm.get("schema", {})))
            body = {}
            rb = op.get("requestBody", {})
            content = (rb.get("content", {}) or {}).get("application/json", {})
            props = ((content.get("schema", {}) or {}).get("properties", {}) or {})
            for pname, pschema in props.items():
                body[pname] = _sample(pschema)
            full = url + ("?" + "&".join(f"{k}={v}" for k, v in query.items())
                          if query else "")
            points.extend(_points_from_request(
                method, full, body or None, "json", "OpenAPI"))
    return _dedupe(points)


# --------------------------------------------------------------------------
# 4) HAR (tarayici DevTools kaydi)
# --------------------------------------------------------------------------
def cookies_from_har(path: str, target: str) -> Dict[str, str]:
    """
    HAR'daki kapsam-ici isteklerin Cookie basliklarindan oturum cerezlerini
    toplar. IDOR/authenticated tarama icin tarayiciyi 'giris yapmis' yapar.
    En cok cerez tasiyan istek referans alinir.
    """
    with open(path, "r", encoding="utf-8") as fh:
        har = json.load(fh)
    best: Dict[str, str] = {}
    for entry in (har.get("log", {}).get("entries", []) or []):
        req = entry.get("request", {})
        if (urlparse(req.get("url", "")).hostname or "") != (urlparse(target).hostname or ""):
            continue
        jar: Dict[str, str] = {}
        # 1) Yapisal cookies alani
        for c in req.get("cookies", []) or []:
            if c.get("name"):
                jar[c["name"]] = c.get("value", "")
        # 2) Cookie basligi (fallback)
        for h in req.get("headers", []) or []:
            if (h.get("name", "").lower() == "cookie") and h.get("value"):
                for part in h["value"].split(";"):
                    if "=" in part:
                        k, v = part.split("=", 1)
                        jar[k.strip()] = v.strip()
        if len(jar) > len(best):
            best = jar
    return best


def from_har(path: str, target: str) -> List[InjectionPoint]:
    with open(path, "r", encoding="utf-8") as fh:
        har = json.load(fh)
    points: List[InjectionPoint] = []
    for entry in (har.get("log", {}).get("entries", []) or []):
        req = entry.get("request", {})
        url = req.get("url", "")
        if not url:
            continue
        if (urlparse(url).hostname or "") != (urlparse(target).hostname or ""):
            continue  # kapsam disi
        method = req.get("method", "GET")
        body = None
        kind = "json"
        pd = req.get("postData")
        if pd:
            mime = (pd.get("mimeType") or "").lower()
            if "json" in mime and pd.get("text"):
                try:
                    body = json.loads(pd["text"])
                except ValueError:
                    body = None
            elif pd.get("params"):
                body = {p.get("name"): p.get("value", "") for p in pd["params"]}
                kind = "form"
        points.extend(_points_from_request(method, url, body, kind, "HAR"))
    return _dedupe(points)

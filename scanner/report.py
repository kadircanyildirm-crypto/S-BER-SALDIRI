"""
scanner/report.py - Bulgulari konsol, JSON ve HTML olarak raporlar.
"""
from __future__ import annotations

import html
import json
from collections import Counter
from dataclasses import asdict
from typing import List

from .engine import ScanResult
from .models import SEVERITY_ORDER, Finding

_SEV_COLORS = {  # HTML rozet renkleri
    "Critical": "#b3123b",
    "High": "#d9480f",
    "Medium": "#c78a00",
    "Low": "#2b7a3f",
    "Info": "#5a6270",
}


def severity_counts(findings: List[Finding]) -> Counter:
    return Counter(f.severity for f in findings)


# --------------------------------------------------------------------------
# Konsol
# --------------------------------------------------------------------------
def to_console(result: ScanResult) -> str:
    lines: List[str] = []
    a = lines.append
    a("=" * 70)
    a("TARAMA RAPORU - " + result.target)
    a("=" * 70)
    counts = severity_counts(result.findings)
    a("Sayfa: {p} | Enjeksiyon noktasi: {i} | Gonderilen istek: {r}".format(
        p=result.pages_crawled, i=result.injection_points, r=result.requests_sent))
    a("Bulgular: " + (", ".join(
        "{s}={n}".format(s=s, n=counts[s]) for s in SEVERITY_ORDER if counts[s])
        or "yok"))
    a("-" * 70)
    if not result.findings:
        a("Hic bulgu yok. (Yine de manuel dogrulama onerilir.)")
        return "\n".join(lines)
    for i, f in enumerate(result.findings, 1):
        a("")
        a("[{i}] ({sev}/{conf}) {title}".format(
            i=i, sev=f.severity, conf=f.confidence, title=f.title))
        a("    URL   : {m} {u}".format(m=f.method, u=f.url))
        if f.param:
            a("    Param : " + f.param)
        if f.cwe:
            a("    CWE   : " + f.cwe)
        a("    Kanit : " + f.evidence)
        if f.detail:
            a("    Aciklama: " + f.detail)
        if f.repro:
            a("    Tekrar : " + f.repro)
        a("    Cozum : " + f.remediation)
        for ref in f.references:
            a("    Kaynak: " + ref)
    _console_llm(result, lines.append)
    a("")
    a("=" * 70)
    return "\n".join(lines)


def _console_llm(result: ScanResult, a) -> None:
    """LLM analist ciktisini konsola ekler (varsa)."""
    an = getattr(result, "llm_analysis", None)
    if not an or not getattr(an, "ok", lambda: False)():
        return
    a("")
    a("-" * 70)
    a("LLM ANALIST (" + (an.provider + "/" if an.provider else "") + an.model + ")")
    a("-" * 70)
    if an.summary:
        a("Ozet: " + an.summary)
    if an.chains:
        a("")
        a("Saldiri zincirleri:")
        for c in an.chains:
            ids = ", ".join("#" + str(i + 1) for i in c.get("finding_ids", []))
            a("  - [{s}] {n} ({ids})".format(
                s=c.get("severity", "?"), n=c.get("name", ""), ids=ids))
            if c.get("narrative"):
                a("      " + c["narrative"])
    fp = [t for t in an.triage if t.get("verdict") == "false_positive"]
    if fp:
        a("")
        a("Olasi yanlis-pozitifler (LLM triyaji):")
        for t in fp:
            a("  - #{i} ({c}): {r}".format(
                i=t.get("id", 0) + 1, c=t.get("confidence", "?"),
                r=t.get("reason", "")))
    if an.priority:
        order = ", ".join("#" + str(i + 1) for i in an.priority[:10])
        a("")
        a("Oncelik sirasi (en acil): " + order)
    if an.usage:
        u = an.usage
        a("")
        if u.get("free"):
            a("LLM maliyeti: giris={i} cikis={o} tok (ucretsiz/yerel)".format(
                i=u.get("input_tokens", 0), o=u.get("output_tokens", 0)))
        else:
            a("LLM maliyeti: giris={i} cikis={o} cache_read={c} tok ~${d}".format(
                i=u.get("input_tokens", 0), o=u.get("output_tokens", 0),
                c=u.get("cache_read_input_tokens", 0),
                d=u.get("estimated_cost_usd", 0)))


# --------------------------------------------------------------------------
# JSON
# --------------------------------------------------------------------------
def to_json(result: ScanResult) -> str:
    data = {
        "target": result.target,
        "summary": {
            "pages_crawled": result.pages_crawled,
            "injection_points": result.injection_points,
            "requests_sent": result.requests_sent,
            "severity_counts": dict(severity_counts(result.findings)),
            "total_findings": len(result.findings),
        },
        "findings": [asdict(f) for f in result.findings],
    }
    an = getattr(result, "llm_analysis", None)
    if an is not None and getattr(an, "ok", lambda: False)():
        data["llm_analysis"] = {
            "model": an.model,
            "summary": an.summary,
            "triage": an.triage,
            "chains": an.chains,
            "priority": an.priority,
            "usage": an.usage,
        }
    return json.dumps(data, indent=2, ensure_ascii=False)


# --------------------------------------------------------------------------
# SARIF 2.1.0 (GitHub code-scanning / CI)
# --------------------------------------------------------------------------
_SARIF_LEVEL = {"Critical": "error", "High": "error", "Medium": "warning",
                "Low": "note", "Info": "note"}


def to_sarif(result: ScanResult) -> str:
    import re as _re
    rules = {}
    results = []
    for f in result.findings:
        rid = f.check_id
        if rid not in rules:
            rules[rid] = {
                "id": rid,
                "name": rid,
                "shortDescription": {"text": f.title},
                "helpUri": (f.references[0] if f.references else ""),
                "properties": {"cwe": f.cwe},
            }
        # url "path:line" veya bir URL olabilir
        uri = f.url
        line = None
        m = _re.search(r":(\d+)$", f.url)
        if m:
            uri = f.url[: m.start()]
            line = int(m.group(1))
        region = {"startLine": line} if line else {"startLine": 1}
        results.append({
            "ruleId": rid,
            "level": _SARIF_LEVEL.get(f.severity, "warning"),
            "message": {"text": "[{sev}/{conf}] {title} — {ev}".format(
                sev=f.severity, conf=f.confidence, title=f.title, ev=f.evidence)},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": uri},
                "region": region}}],
            "properties": {"severity": f.severity, "confidence": f.confidence,
                           "remediation": f.remediation, "cwe": f.cwe},
        })
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "EtikSiberLab-Scanner",
                "informationUri": "https://github.com/kadircanyildirm-crypto/S-BER-SALDIRI",
                "version": "1.0.0",
                "rules": list(rules.values()),
            }},
            "results": results,
        }],
    }
    return json.dumps(doc, indent=2, ensure_ascii=False)


# --------------------------------------------------------------------------
# HTML
# --------------------------------------------------------------------------
def to_html(result: ScanResult) -> str:
    counts = severity_counts(result.findings)
    badges = "".join(
        '<span class="pill" style="background:{c}">{s}: {n}</span>'.format(
            c=_SEV_COLORS[s], s=s, n=counts[s])
        for s in SEVERITY_ORDER if counts[s]
    ) or '<span class="pill" style="background:#2b7a3f">Bulgu yok</span>'

    rows = []
    for i, f in enumerate(result.findings, 1):
        refs = "".join(
            '<div><a href="{r}" target="_blank" rel="noopener">{r}</a></div>'.format(
                r=html.escape(ref)) for ref in f.references)
        rows.append("""
        <details class="finding">
          <summary>
            <span class="pill" style="background:{color}">{sev}</span>
            <span class="conf">{conf}</span>
            <span class="ftitle">{title}</span>
          </summary>
          <div class="body">
            <p><b>URL:</b> <code>{method} {url}</code></p>
            {param}
            {cwe}
            <p><b>Kanit:</b> {evidence}</p>
            <p><b>Aciklama:</b> {detail}</p>
            {repro}
            <p class="fix"><b>Cozum:</b> {remediation}</p>
            {refs}
          </div>
        </details>""".format(
            color=_SEV_COLORS[f.severity], sev=f.severity, conf=html.escape(f.confidence),
            title=html.escape(f.title), method=html.escape(f.method),
            url=html.escape(f.url),
            param=("<p><b>Param:</b> <code>" + html.escape(f.param) + "</code></p>")
            if f.param else "",
            cwe=("<p><b>CWE:</b> " + html.escape(f.cwe) + "</p>") if f.cwe else "",
            evidence=html.escape(f.evidence), detail=html.escape(f.detail),
            repro=("<p><b>Tekrar:</b> <code>" + html.escape(f.repro) + "</code></p>")
            if f.repro else "",
            remediation=html.escape(f.remediation), refs=refs))

    llm_html = _html_llm(getattr(result, "llm_analysis", None))

    return """<!doctype html>
<html lang="tr"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Tarama Raporu - {target}</title>
<style>
  :root {{ color-scheme: light dark; }}
  body {{ font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
         margin: 0; padding: 24px; background:#0f1115; color:#e6e8eb; }}
  h1 {{ font-size: 1.3rem; margin: 0 0 4px; }}
  .meta {{ color:#9aa2ad; font-size:.9rem; margin-bottom:14px; }}
  .pill {{ color:#fff; padding:2px 9px; border-radius:999px; font-size:.78rem;
          margin-right:6px; white-space:nowrap; }}
  .conf {{ color:#9aa2ad; font-size:.8rem; margin-right:8px; }}
  .finding {{ background:#171a21; border:1px solid #262b34; border-radius:10px;
             margin:10px 0; padding:6px 14px; }}
  summary {{ cursor:pointer; display:flex; align-items:center; gap:6px;
            padding:8px 0; }}
  .ftitle {{ font-weight:600; }}
  .body {{ border-top:1px solid #262b34; padding-top:10px; font-size:.92rem;
          line-height:1.5; }}
  code {{ background:#0b0d11; padding:2px 6px; border-radius:6px;
         word-break:break-all; }}
  .fix {{ color:#7ee0a2; }}
  a {{ color:#6cb2ff; }}
  .head {{ display:flex; flex-wrap:wrap; align-items:center; gap:6px;
          margin-bottom:10px; }}
  .llm {{ background:#141b17; border:1px solid #24402e; border-left:4px solid #2fbf71;
         border-radius:10px; margin:10px 0 16px; padding:6px 16px; }}
  .llm h2 {{ font-size:1.05rem; margin:10px 0 6px; color:#7ee0a2; }}
  .llm ul {{ margin:6px 0; padding-left:20px; }}
  .llm li {{ margin:6px 0; line-height:1.5; }}
</style></head><body>
  <h1>Guvenlik Tarama Raporu</h1>
  <div class="meta">Hedef: <code>{target}</code> &middot; {pages} sayfa &middot;
    {ips} enjeksiyon noktasi &middot; {reqs} istek</div>
  <div class="head">{badges}</div>
  {llm}
  {rows}
  <p class="meta">Not: Bulgular otomatik uretilmistir; kritik olanlari manuel
    dogrulayin. Yalnizca yetkiniz olan sistemleri test edin.</p>
</body></html>""".format(
        target=html.escape(result.target), pages=result.pages_crawled,
        ips=result.injection_points, reqs=result.requests_sent, badges=badges,
        llm=llm_html,
        rows="\n".join(rows) or "<p>Hic bulgu yok.</p>")


def _html_llm(an) -> str:
    """LLM analist ciktisini HTML bloguna cevirir (varsa)."""
    if not an or not getattr(an, "ok", lambda: False)():
        return ""
    label = ((getattr(an, "provider", "") + "/") if getattr(an, "provider", "")
             else "") + getattr(an, "model", "")
    parts = ['<div class="llm"><h2>LLM Analist &middot; <span class="conf">'
             + html.escape(label) + "</span></h2>"]
    if an.summary:
        parts.append("<p><b>Ozet:</b> " + html.escape(an.summary) + "</p>")
    if an.chains:
        parts.append("<p><b>Saldiri zincirleri:</b></p><ul>")
        for c in an.chains:
            ids = ", ".join("#" + str(i + 1) for i in c.get("finding_ids", []))
            parts.append(
                '<li><span class="pill" style="background:{col}">{sev}</span> '
                "<b>{n}</b> <span class=\"conf\">({ids})</span><br>{nar}</li>".format(
                    col=_SEV_COLORS.get(c.get("severity", "Info"), "#5a6270"),
                    sev=html.escape(c.get("severity", "?")),
                    n=html.escape(c.get("name", "")), ids=html.escape(ids),
                    nar=html.escape(c.get("narrative", ""))))
        parts.append("</ul>")
    fp = [t for t in an.triage if t.get("verdict") == "false_positive"]
    if fp:
        parts.append("<p><b>Olasi yanlis-pozitifler (triyaj):</b></p><ul>")
        for t in fp:
            parts.append("<li>#{i} <span class=\"conf\">({c})</span> {r}</li>".format(
                i=t.get("id", 0) + 1, c=html.escape(t.get("confidence", "?")),
                r=html.escape(t.get("reason", ""))))
        parts.append("</ul>")
    if an.priority:
        order = ", ".join("#" + str(i + 1) for i in an.priority[:10])
        parts.append("<p><b>Oncelik (en acil):</b> " + html.escape(order) + "</p>")
    if an.usage:
        u = an.usage
        if u.get("free"):
            parts.append('<p class="meta">Token: giris={i} cikis={o} '
                         "&middot; ucretsiz/yerel</p>".format(
                             i=u.get("input_tokens", 0), o=u.get("output_tokens", 0)))
        else:
            parts.append('<p class="meta">Token: giris={i} cikis={o} cache_read={c}'
                         " &middot; tahmini ~${d}</p>".format(
                             i=u.get("input_tokens", 0), o=u.get("output_tokens", 0),
                             c=u.get("cache_read_input_tokens", 0),
                             d=u.get("estimated_cost_usd", 0)))
    parts.append("</div>")
    return "\n".join(parts)

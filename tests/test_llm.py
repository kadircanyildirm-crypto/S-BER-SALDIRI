"""
tests/test_llm.py - LLM analist katmani (scanner/llm) icin cevrimdisi testler.

Gercek API'ye / gercek modele ISTEK GONDERMEZ:
  * ollama & openai yollari: 'requests' sahtelenir (monkeypatch).
  * anthropic yolu: 'anthropic' modulu sahtelenir (sys.modules).
Boylece testler sifir maliyetle, kapali devre calisir (projenin felsefesi).

Kanitlananlar:
  * build_digest: kompaktlastirma, max_findings kesme, kanit kirpma, needs_triage.
  * extract_json: duz / ```json cerceveli / metne gomulu JSON'u cikarir.
  * ollama (VARSAYILAN, ucretsiz): parse + free-usage + structured 'format' gecisi.
  * openai-uyumlu uc: parse + base_url/model zorunlulugu.
  * anthropic (ucretli): parse + prompt-cache + json_schema + gercek maliyet.
  * Graceful: saglayici yok/kapali/patlarsa TARAMA dusmez, error dolar.
  * Rapor: to_console / to_json / to_html LLM bolumunu isler.
"""
from __future__ import annotations

import json
import sys
import types

import pytest

import scanner.llm.providers as prov
from scanner.engine import ScanResult
from scanner.llm import LLMConfig, analyze, build_digest, is_available
from scanner.llm.providers import extract_json
from scanner.models import Finding
from scanner.report import to_console, to_html, to_json


# --------------------------------------------------------------------------
# Yardimcilar
# --------------------------------------------------------------------------
def _findings(n=3):
    out = []
    for i in range(n):
        out.append(Finding(
            check_id="sqli" if i == 0 else "xss",
            title="Test bulgu %d" % i,
            severity="Critical" if i == 0 else "Medium",
            confidence="Kesin" if i == 0 else "Olasi",
            url="http://127.0.0.1/p%d?q=1" % i,
            param="q",
            evidence="k" * 500,  # uzun kanit -> kirpma testi
            cwe="CWE-89",
        ))
    return out


_CANNED = {
    "summary": "Kritik SQLi mevcut; acil kapatilmali.",
    "triage": [
        {"id": 1, "verdict": "false_positive", "confidence": "high",
         "reason": "Yansima yok; yanlis pozitif."},
    ],
    "chains": [
        {"name": "SQLi zinciri", "finding_ids": [0],
         "severity": "Critical", "narrative": "q parametresi uzerinden DB okunur."},
    ],
    "priority": [0, 1, 2],
}
_CANNED_JSON = json.dumps(_CANNED, ensure_ascii=False)


def _fake_requests(monkeypatch, *, tags=None, get_exc=None, post_exc=None,
                   capture=None):
    """prov.requests.get/post yerine sahte surum koyar (ollama+openai)."""
    class _R:
        def __init__(self, data):
            self._d = data

        def json(self):
            return self._d

        def raise_for_status(self):
            pass

    def fake_get(url, **kw):
        if get_exc:
            raise get_exc
        models = tags if tags is not None else [{"name": "llama3.1:latest"}]
        return _R({"models": models})

    def fake_post(url, **kw):
        if capture is not None:
            capture["url"] = url
            capture["json"] = kw.get("json")
        if post_exc:
            raise post_exc
        if "/api/chat" in url:  # ollama
            return _R({"message": {"content": _CANNED_JSON},
                       "prompt_eval_count": 900, "eval_count": 250})
        return _R({"choices": [{"message": {"content": _CANNED_JSON}}],  # openai
                   "usage": {"prompt_tokens": 800, "completion_tokens": 200}})

    monkeypatch.setattr(prov.requests, "get", fake_get)
    monkeypatch.setattr(prov.requests, "post", fake_post)


def _fake_anthropic(monkeypatch, *, raise_exc=None, refusal=False, capture=None):
    class _Usage:
        input_tokens = 1200
        output_tokens = 300
        cache_read_input_tokens = 800
        cache_creation_input_tokens = 0

    class _Block:
        type = "text"
        text = _CANNED_JSON

    class _Resp:
        content = [_Block()]
        stop_reason = "refusal" if refusal else "end_turn"
        stop_details = types.SimpleNamespace(category="cyber") if refusal else None
        usage = _Usage()

    class _Messages:
        def create(self, **kw):
            if capture is not None:
                capture.update(kw)
            if raise_exc is not None:
                raise raise_exc
            return _Resp()

    class _Client:
        def __init__(self, **kw):
            self.messages = _Messages()

    mod = types.ModuleType("anthropic")
    mod.Anthropic = _Client
    monkeypatch.setitem(sys.modules, "anthropic", mod)
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-key")


# --------------------------------------------------------------------------
# build_digest
# --------------------------------------------------------------------------
def test_digest_compacts_and_truncates():
    cfg = LLMConfig(max_findings=2, max_evidence_chars=50)
    digest, truncated = build_digest(_findings(5), cfg)
    assert len(digest) == 2
    assert truncated == 3
    assert len(digest[0]["evidence"]) <= 50
    assert digest[0]["severity"] == "Critical"


def test_digest_needs_triage_flag():
    digest, _ = build_digest(_findings(3), LLMConfig())
    by_conf = {d["confidence"]: d["needs_triage"] for d in digest}
    assert by_conf["Kesin"] is False
    assert by_conf["Olasi"] is True


# --------------------------------------------------------------------------
# extract_json (kucuk/acik modeller icin saglamlik)
# --------------------------------------------------------------------------
def test_extract_json_plain():
    assert extract_json('{"a": 1}') == {"a": 1}


def test_extract_json_fenced():
    assert extract_json('```json\n{"a": 1}\n```') == {"a": 1}


def test_extract_json_in_prose():
    txt = 'Iste sonuc: {"a": 1, "b": [2,3]} umarim yardimci olur.'
    assert extract_json(txt) == {"a": 1, "b": [2, 3]}


def test_extract_json_none():
    assert extract_json("hic json yok") is None
    assert extract_json("") is None


# --------------------------------------------------------------------------
# Ollama (VARSAYILAN, ucretsiz/yerel)
# --------------------------------------------------------------------------
def test_ollama_analyze_free(monkeypatch):
    cap = {}
    _fake_requests(monkeypatch, capture=cap)
    result = ScanResult(target="http://127.0.0.1", findings=_findings(3))
    an = analyze(result, LLMConfig(enabled=True))  # provider varsayilan ollama

    assert an.ok()
    assert an.provider == "ollama"
    assert an.model == "llama3.1"
    assert an.chains and an.chains[0]["severity"] == "Critical"
    assert an.priority == [0, 1, 2]
    # UCRETSIZ: maliyet 0, free bayragi
    assert an.usage["free"] is True
    assert an.usage["estimated_cost_usd"] == 0.0
    assert an.usage["input_tokens"] == 900
    # structured output: JSON semasi 'format' olarak gecti
    assert cap["json"]["format"]["type"] == "object"
    assert cap["json"]["stream"] is False


def test_ollama_unavailable_when_down(monkeypatch):
    _fake_requests(monkeypatch, get_exc=ConnectionError("refused"))
    reason = is_available(LLMConfig(provider="ollama"))
    assert "Ollama" in reason


def test_ollama_model_not_pulled(monkeypatch):
    _fake_requests(monkeypatch, tags=[{"name": "mistral:latest"}])
    reason = is_available(LLMConfig(provider="ollama", model="llama3.1"))
    assert "pull" in reason.lower()


def test_ollama_call_failure_is_graceful(monkeypatch):
    _fake_requests(monkeypatch, post_exc=RuntimeError("boom"))
    result = ScanResult(target="http://127.0.0.1", findings=_findings(1))
    an = analyze(result, LLMConfig(enabled=True))
    assert not an.ok()
    assert "boom" in an.error


# --------------------------------------------------------------------------
# OpenAI-uyumlu uc (llama.cpp / LM Studio / vLLM / OpenRouter ...)
# --------------------------------------------------------------------------
def test_openai_analyze(monkeypatch):
    cap = {}
    _fake_requests(monkeypatch, capture=cap)
    result = ScanResult(target="http://127.0.0.1", findings=_findings(2))
    cfg = LLMConfig(enabled=True, provider="openai",
                    base_url="http://localhost:8080/v1", model="qwen2.5")
    an = analyze(result, cfg)
    assert an.ok()
    assert an.provider == "openai"
    assert an.usage["free"] is True
    assert cap["url"].endswith("/v1/chat/completions")
    assert cap["json"]["response_format"]["type"] == "json_object"


def test_openai_requires_base_url():
    reason = is_available(LLMConfig(provider="openai", model="x"))
    assert "base" in reason.lower() or "URL" in reason


def test_openai_requires_model():
    reason = is_available(LLMConfig(provider="openai",
                                    base_url="http://localhost:8080/v1"))
    assert "model" in reason.lower()


# --------------------------------------------------------------------------
# Anthropic (ucretli) -- opsiyonel
# --------------------------------------------------------------------------
def test_anthropic_analyze_paid(monkeypatch):
    cap = {}
    _fake_anthropic(monkeypatch, capture=cap)
    result = ScanResult(target="http://127.0.0.1", findings=_findings(3))
    an = analyze(result, LLMConfig(enabled=True, provider="anthropic",
                                   model="claude-haiku-4-5"))
    assert an.ok()
    assert an.provider == "anthropic"
    assert an.usage["free"] is False
    assert an.usage["estimated_cost_usd"] > 0
    # token tasarrufu kanitlari
    assert cap["system"][0]["cache_control"]["type"] == "ephemeral"
    assert cap["output_config"]["format"]["type"] == "json_schema"
    assert cap["output_config"]["effort"] == "low"


def test_anthropic_refusal_is_graceful(monkeypatch):
    _fake_anthropic(monkeypatch, refusal=True)
    result = ScanResult(target="http://127.0.0.1", findings=_findings(1))
    an = analyze(result, LLMConfig(enabled=True, provider="anthropic"))
    assert not an.ok()
    assert "refusal" in an.error.lower()


def test_anthropic_unavailable_without_package(monkeypatch):
    monkeypatch.setitem(sys.modules, "anthropic", None)  # import -> ImportError
    reason = is_available(LLMConfig(provider="anthropic", api_key="x"))
    assert reason


# --------------------------------------------------------------------------
# Ortak: bulgu yok
# --------------------------------------------------------------------------
def test_analyze_no_findings(monkeypatch):
    _fake_requests(monkeypatch)
    result = ScanResult(target="http://127.0.0.1", findings=[])
    an = analyze(result, LLMConfig(enabled=True))
    assert not an.ok()


# --------------------------------------------------------------------------
# Rapor entegrasyonu
# --------------------------------------------------------------------------
def test_reports_render_llm_section(monkeypatch):
    _fake_requests(monkeypatch)
    result = ScanResult(target="http://127.0.0.1", findings=_findings(3),
                        pages_crawled=1, injection_points=1, requests_sent=5)
    result.llm_analysis = analyze(result, LLMConfig(enabled=True))

    console = to_console(result)
    assert "LLM ANALIST" in console
    assert "ollama" in console
    assert "ucretsiz/yerel" in console

    data = json.loads(to_json(result))
    assert "llm_analysis" in data
    assert data["llm_analysis"]["priority"] == [0, 1, 2]
    assert data["llm_analysis"]["usage"]["free"] is True

    html_out = to_html(result)
    assert "LLM Analist" in html_out
    assert "SQLi" in html_out


def test_reports_without_llm_are_unchanged():
    result = ScanResult(target="http://127.0.0.1", findings=_findings(1),
                        pages_crawled=1, injection_points=1, requests_sent=1)
    assert "LLM ANALIST" not in to_console(result)
    assert "llm_analysis" not in json.loads(to_json(result))
